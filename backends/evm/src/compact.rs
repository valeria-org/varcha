//! Legacy EVM decoding. Width, availability and control flow are sufficient
//! for a scan. The payload stays borrowed even for a short PUSH at EOF.

use super::{FORKS, Fork, Opcode, fork, opcode, push_width};
use varcha_core::{Effects, Error, Flow, Instruction, Operand, Profile, Result, Summary};

/// Fork validation occurs once per decoder. Copying a decoder copies only a fork.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompactDecoder {
    version: Fork,
}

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

const _: () = assert!(size_of::<CompactInstruction<'_>>() <= 32);

// A four-byte projection of the handwritten descriptor. Stack effects fit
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
        let stack = if self.available {
            SHAPES[self.byte as usize].stack
        } else {
            0
        };
        Effects {
            pop: Some((stack & 15).into()),
            push: Some((stack >> 4).into()),
            reads: u8::from(self.available && self.advance > 1),
            ..Effects::default()
        }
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
    pub fn new(profile: Profile) -> Result<Self> {
        Ok(Self {
            version: fork(profile)?,
        })
    }

    pub const fn profile(&self) -> Profile {
        self.version.profile()
    }

    #[inline]
    pub fn decode<'a>(
        &'a self,
        bytes: &'a [u8],
        ip: u64,
        final_input: bool,
    ) -> Result<CompactInstruction<'a>> {
        Ok(Span::read(bytes, final_input)?.at(self.version, ip))
    }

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
    pub const fn profile(&self) -> Profile {
        self.op.version.profile()
    }
    pub const fn code(&self) -> u32 {
        self.op.byte as u32
    }
    pub const fn bytes(&self) -> &'a [u8] {
        self.bytes
    }
    pub const fn ip(&self) -> u64 {
        self.ip
    }
    pub const fn flow(&self) -> Flow {
        self.op.flow
    }
    pub const fn is_available(&self) -> bool {
        self.op.available
    }
    pub const fn len(&self) -> usize {
        self.bytes.len()
    }
    pub const fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Logical PC increment, including any implicit zero suffix of a final PUSH.
    pub const fn advance(&self) -> u64 {
        self.op.advance as u64
    }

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

    pub fn mnemonic(&self) -> &'static str {
        self.descriptor().map_or("INVALID", |op| op.name)
    }

    /// Actual, unpadded bytes of PUSH1 through PUSH32. A final short PUSH
    /// can have an empty payload. PUSH0 has no explicit operand.
    #[inline]
    pub fn payload(&self) -> Option<&'a [u8]> {
        (self.op.advance > 1).then(|| &self.bytes[1..])
    }

    pub fn operands(&self) -> [Operand<'a>; 5] {
        let mut slots = [Operand::None; 5];
        if let Some(data) = self.payload() {
            slots[0] = Operand::Bytes(data);
        }
        slots
    }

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

#[cfg(feature = "asm")]
pub(super) fn record(profile: Profile, ip: u64, bytes: &[u8], byte: u8) -> Result<Instruction<'_>> {
    Ok(Operation::new(fork(profile)?, byte, SHAPES[byte as usize]).record(ip, bytes))
}
