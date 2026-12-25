//! Legacy EVM decoding. Width, availability and control flow are sufficient
//! for a scan. The payload stays borrowed even for a short PUSH at EOF.

use super::{FORKS, Fork, Opcode, fork, opcode, push_width};
#[cfg(feature = "format")]
use varcha_core::Syntax;
use varcha_core::{
    CompactBackend, CompactRecordView, Effects, Error, Flow, Instruction, Operand, Profile, Result,
    State, Summary, Target,
};

/// Fork validation occurs once per decoder. Copying a decoder copies only a fork.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompactDecoder {
    version: Fork,
}

const _: () = assert!(core::mem::size_of::<CompactDecoder>() <= 40);

/// A borrowed instruction with a physical span and a separate VM increment.
/// The fork fits in the same word as the four cached instruction fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompactInstruction<'a> {
    bytes: &'a [u8],
    ip: u64,
    op: Operation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Operation {
    version: Fork,
    byte: u8,
    advance: u8,
    flow: Flow,
    available: bool,
}

const _: () = assert!(size_of::<CompactInstruction<'_>>() == 32);

// A four-byte projection of the explicit descriptor. Stack effects fit
// in the remaining byte, so they can be queried without a mnemonic lookup.
// Names (including the Paris rename) and depth stay cold.
#[derive(Clone, Copy)]
struct Shape {
    since: u8,
    flow: Flow,
    advance: u8,
    stack: u8,
}

static SHAPES: [Shape; 256] = {
    let mut shapes = [Shape {
        since: FORKS.len() as u8,
        flow: Flow::Trap,
        advance: 1,
        stack: 0,
    }; 256];
    let mut n = 0;
    while n < shapes.len() {
        if let Some(op) = opcode(n as u8, Fork::Osaka) {
            assert!(op.pop < 16 && op.push < 16);
            shapes[n] = Shape {
                stack: op.pop | op.push << 4,
                since: op.introduced as u8,
                flow: op.flow,
                advance: match push_width(n as u32) {
                    Some(width) => 1 + width as u8,
                    None => 1,
                },
            };
        }
        n += 1;
    }
    shapes
};

struct Span<'a> {
    bytes: &'a [u8],
    byte: u8,
    shape: Shape,
}

impl<'a> Span<'a> {
    #[inline]
    fn read(bytes: &'a [u8], final_input: bool) -> Result<Self> {
        let Some(&byte) = bytes.first() else {
            return Err(if final_input {
                Error::Truncated
            } else {
                Error::NeedMore(1)
            });
        };
        let shape = SHAPES[byte as usize];
        let full = shape.advance as usize;
        if !final_input && bytes.len() < full {
            return Err(Error::NeedMore(full - bytes.len()));
        }
        Ok(Self {
            bytes: &bytes[..full.min(bytes.len())],
            byte,
            shape,
        })
    }

    #[inline]
    fn at(self, version: Fork, ip: u64) -> CompactInstruction<'a> {
        CompactInstruction {
            bytes: self.bytes,
            ip,
            op: Operation::new(version, self.byte, self.shape),
        }
    }
}

#[inline]
pub(crate) fn effects_of(byte: u8, available: bool) -> Effects {
    let stack = if available {
        SHAPES[byte as usize].stack
    } else {
        0
    };
    Effects {
        pop: Some((stack & 15).into()),
        push: Some((stack >> 4).into()),
        reads: u8::from(available && SHAPES[byte as usize].advance > 1),
        ..Effects::default()
    }
}

impl Operation {
    #[inline]
    fn new(version: Fork, byte: u8, shape: Shape) -> Self {
        let available = version as u8 >= shape.since;
        Self {
            version,
            byte,
            advance: shape.advance,
            available,
            flow: if available { shape.flow } else { Flow::Trap },
        }
    }

    #[inline]
    fn effects(self) -> Effects {
        effects_of(self.byte, self.available)
    }

    #[inline]
    fn record(self, ip: u64, bytes: &[u8]) -> Instruction<'_> {
        let descriptor = opcode(self.byte, self.version);
        let mnemonic = descriptor.map_or("INVALID", |op| op.name);
        let mut i = Instruction::new(
            self.version.profile(),
            ip,
            bytes,
            self.byte.into(),
            mnemonic,
        );
        i.advance = self.advance.into();
        i.available = self.available;
        i.flow = self.flow;
        i.effects = self.effects();
        i
    }
}

impl CompactDecoder {
    /// Create a compact decoder for `profile`.
    ///
    /// Returns [`Error::Profile`] if `profile` is not a valid EVM fork profile.
    pub fn new(profile: Profile) -> Result<Self> {
        Ok(Self {
            version: fork(profile)?,
        })
    }

    /// Return the profile configured on this decoder.
    pub const fn profile(&self) -> Profile {
        self.version.profile()
    }

    /// Decode one instruction into a borrowed 32-byte [`CompactInstruction`].
    #[inline]
    pub fn decode<'a>(
        &self,
        bytes: &'a [u8],
        ip: u64,
        final_input: bool,
    ) -> Result<CompactInstruction<'a>> {
        Ok(Span::read(bytes, final_input)?.at(self.version, ip))
    }

    /// Decode one instruction along with unchanged decoder `state`.
    #[inline]
    pub fn read<'a>(
        &self,
        bytes: &'a [u8],
        ip: u64,
        state: State,
        final_input: bool,
    ) -> Result<(CompactInstruction<'a>, State)> {
        Ok((self.decode(bytes, ip, final_input)?, state))
    }

    /// Scan one instruction without materializing operands, names, or effects.
    #[inline]
    pub fn scan(
        &self,
        bytes: &[u8],
        ip: u64,
        state: State,
        position: usize,
        final_input: bool,
    ) -> Result<(Summary, State)> {
        Ok((self.summary_at(bytes, ip, position, final_input)?, state))
    }

    /// Decode one instruction directly into an owned 32-byte [`crate::Inst`].
    ///
    /// Returns [`Error::Unsupported`] for `PUSH17`..`PUSH32` whose high 128
    /// bits are nonzero.
    #[inline]
    pub fn decode_inst(&self, bytes: &[u8], ip: u64, final_input: bool) -> Result<crate::Inst> {
        let span = Span::read(bytes, final_input)?;
        crate::inst::pack_decoded(self.version, ip, span.bytes)
    }

    /// Scan one instruction at position `0` without materializing operands or names.
    #[inline]
    pub fn summary(&self, bytes: &[u8], ip: u64, final_input: bool) -> Result<Summary> {
        self.summary_at(bytes, ip, 0, final_input)
    }

    /// Scan one instruction without materializing operands, names or effects.
    #[inline]
    pub fn summary_at(
        &self,
        bytes: &[u8],
        ip: u64,
        position: usize,
        final_input: bool,
    ) -> Result<Summary> {
        Ok(self.decode(bytes, ip, final_input)?.summary(position))
    }
}

impl<'a> CompactInstruction<'a> {
    /// Return the profile used to decode this instruction.
    pub const fn profile(&self) -> Profile {
        self.op.version.profile()
    }
    /// Return the opcode byte ID.
    pub const fn code(&self) -> u32 {
        self.op.byte as u32
    }
    /// Return the byte offset of the opcode (always `0` for EVM).
    pub const fn opcode_offset(&self) -> usize {
        0
    }
    /// Return the modifier mask (always `0` for decoded EVM instructions).
    pub const fn modifiers(&self) -> u64 {
        0
    }
    /// Return the borrowed physical instruction bytes.
    pub const fn bytes(&self) -> &'a [u8] {
        self.bytes
    }
    /// Return the instruction address.
    pub const fn ip(&self) -> u64 {
        self.ip
    }
    /// Return the effective structural control-flow class.
    pub const fn flow(&self) -> Flow {
        self.op.flow
    }
    /// Return whether the opcode is available on this instruction's fork.
    pub const fn available(&self) -> bool {
        self.op.available
    }
    /// Alias for [`Self::available`].
    pub const fn is_available(&self) -> bool {
        self.op.available
    }
    /// Return the physical byte length (may be shorter than [`Self::advance`] at EOF).
    pub const fn len(&self) -> usize {
        self.bytes.len()
    }
    /// Return whether the physical slice is empty (always `false` for decoded records).
    pub const fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Logical PC increment, including any implicit zero suffix of a final PUSH.
    pub const fn advance(&self) -> u64 {
        self.op.advance as u64
    }

    /// Build a [`Summary`] for this instruction at input byte offset `position`.
    #[inline]
    pub fn summary(&self, position: usize) -> Summary {
        Summary {
            position,
            ip: self.ip,
            len: self.len(),
            advance: self.advance(),
            code: self.code(),
            flow: self.flow(),
            available: self.is_available(),
        }
    }

    /// Known but disabled opcodes retain their descriptor. Unknown bytes have none.
    pub fn descriptor(&self) -> Option<Opcode> {
        opcode(self.op.byte, self.op.version)
    }

    /// Return the mnemonic for this instruction's fork and opcode.
    pub fn mnemonic(&self) -> &'static str {
        self.descriptor().map_or("INVALID", |op| op.name)
    }

    /// Actual, unpadded bytes of PUSH1 through PUSH32. A final short PUSH
    /// can have an empty payload. PUSH0 has no explicit operand.
    #[inline]
    pub fn payload(&self) -> Option<&'a [u8]> {
        (self.op.advance > 1).then(|| &self.bytes[1..])
    }

    /// Return the number of explicit operands (`1` for `PUSH1`..`PUSH32`, else `0`).
    #[inline]
    pub const fn operand_count(&self) -> usize {
        (self.op.advance > 1) as usize
    }

    /// Return explicit operand slot `n`, or [`Operand::None`] past slot `0`.
    #[inline]
    pub fn operand(&self, n: usize) -> Operand<'a> {
        if n == 0 {
            self.payload().map_or(Operand::None, Operand::Bytes)
        } else {
            Operand::None
        }
    }

    /// Return the five-slot operand array matching [`crate::decode`].
    pub fn operands(&self) -> [Operand<'a>; 5] {
        let mut slots = [Operand::None; 5];
        if let Some(data) = self.payload() {
            slots[0] = Operand::Bytes(data);
        }
        slots
    }

    /// Return the stack effects for this instruction on its active fork.
    #[inline]
    pub fn effects(&self) -> Effects {
        self.op.effects()
    }

    /// Materialize an editable instruction without parsing the byte stream again.
    #[inline]
    pub fn expand(&self) -> Instruction<'a> {
        let mut i = self.op.record(self.ip, self.bytes);
        if let Some(data) = self.payload() {
            i.operands[0] = Operand::Bytes(data);
        }
        i
    }

    /// Pack this borrowed view into an owned 32-byte [`crate::Inst`].
    ///
    /// Returns [`Error::Unsupported`] for `PUSH17`..`PUSH32` whose high 128
    /// bits are nonzero.
    #[inline]
    pub fn try_inst(&self) -> Result<crate::Inst> {
        crate::inst::pack_decoded(self.op.version, self.ip, self.bytes)
    }

    /// Format this compact instruction using `syntax`.
    #[cfg(feature = "format")]
    pub fn format(&self, syntax: Syntax, out: &mut dyn core::fmt::Write) -> core::fmt::Result {
        crate::format(&self.expand(), syntax, out)
    }
}

impl<'a> CompactRecordView<'a> for CompactInstruction<'a> {
    type Record = crate::Inst;

    #[inline]
    fn profile(&self) -> Profile {
        self.profile()
    }

    #[inline]
    fn ip(&self) -> u64 {
        self.ip()
    }

    #[inline]
    fn bytes(&self) -> &'a [u8] {
        self.bytes()
    }

    #[inline]
    fn advance(&self) -> u64 {
        self.advance()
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
    fn operands(&self) -> [varcha_core::Operand<'a>; 5] {
        self.operands()
    }

    #[inline]
    fn operand_count(&self) -> usize {
        self.operand_count()
    }

    #[inline]
    fn operand(&self, index: usize) -> varcha_core::Operand<'a> {
        self.operand(index)
    }

    #[inline]
    fn expand(&self) -> Instruction<'a> {
        self.expand()
    }

    #[inline]
    fn try_record(&self) -> Result<Self::Record> {
        self.try_inst()
    }

    #[cfg(feature = "format")]
    #[inline]
    fn format_view(
        &self,
        syntax: varcha_core::Syntax,
        out: &mut dyn core::fmt::Write,
    ) -> core::fmt::Result {
        if syntax != varcha_core::Syntax::Default {
            return Err(core::fmt::Error);
        }
        if let Ok(inst) = self.try_inst() {
            crate::format_inst(&inst, out)
        } else {
            crate::format(&self.expand(), syntax, out)
        }
    }
}

impl CompactBackend for CompactDecoder {
    const TARGET: Target = Target::Evm;
    type View<'a> = CompactInstruction<'a>;
    type Record = crate::Inst;

    #[inline]
    fn new(profile: Profile) -> Result<Self> {
        Self::new(profile)
    }

    #[inline]
    fn profile(&self) -> Profile {
        self.profile()
    }

    #[inline]
    fn read_view<'a>(
        &'a self,
        bytes: &'a [u8],
        ip: u64,
        state: State,
        final_input: bool,
    ) -> Result<(Self::View<'a>, State)> {
        self.read(bytes, ip, state, final_input)
    }

    #[inline]
    fn scan_summary(
        &self,
        bytes: &[u8],
        ip: u64,
        state: State,
        position: usize,
        final_input: bool,
    ) -> Result<(Summary, State)> {
        self.scan(bytes, ip, state, position, final_input)
    }

    #[inline]
    fn decode_record(
        &self,
        bytes: &[u8],
        ip: u64,
        state: State,
        final_input: bool,
    ) -> Result<(Self::Record, usize, u64, State)> {
        let inst = self.decode_inst(bytes, ip, final_input)?;
        // Short final PUSH records have a physical span shorter than their VM PC increment.
        Ok((inst, inst.len(), inst.advance(), state))
    }
}

#[inline]
pub(super) fn decode(
    profile: Profile,
    bytes: &[u8],
    ip: u64,
    final_input: bool,
) -> Result<Instruction<'_>> {
    // Preserve the single-step API's precedence of input errors over profile errors.
    let span = Span::read(bytes, final_input)?;
    Ok(span.at(fork(profile)?, ip).expand())
}

#[cfg(feature = "encode")]
pub(super) fn record_any(
    profile: Profile,
    ip: u64,
    bytes: &[u8],
    byte: u8,
) -> Result<Instruction<'_>> {
    Ok(Operation::new(fork(profile)?, byte, SHAPES[byte as usize]).record(ip, bytes))
}

#[cfg(feature = "asm")]
pub(super) fn record(profile: Profile, ip: u64, bytes: &[u8], byte: u8) -> Result<Instruction<'_>> {
    record_any(profile, ip, bytes, byte)
}
