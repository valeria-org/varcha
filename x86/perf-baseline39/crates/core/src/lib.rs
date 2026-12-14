#![no_std]
#![forbid(unsafe_code)]
#[cfg(feature = "format")]
pub mod printing;
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u16)]
pub enum Target {
    X86 = 1,
    Arm,
    Mips,
    Power,
    Evm,
    Lua,
    CPython,
    Wasm,
    Cil,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Profile {
    pub target: Target,
    /// Additional target-local features. Zero for targets without extensions.
    pub extensions: u64,
    /// Independent high word of target-local extensions. Defaults to zero.
    pub extensions_hi: u64,
    /// Third target-local extension word. Independent of options and the first two masks.
    pub extensions_2: u64,
    pub mode: u32,
    pub options: u64,
}
impl Profile {
    /// IP is expressed in bytes, independent of how the ISA scales displacements.
    #[inline]
    pub fn next_ip(self, ip: u64, advance: u64) -> u64 {
        let next = ip.wrapping_add(advance);
        match self.target {
            Target::X86 if self.mode == 16 => next & 0xffff,
            Target::X86 if self.mode == 32 => next & 0xffff_ffff,
            Target::Arm | Target::Power | Target::Mips if self.mode != 64 => next & 0xffff_ffff,
            _ => next,
        }
    }
    pub const fn new(target: Target, mode: u32) -> Self {
        Self {
            target,
            extensions: 0,
            extensions_hi: 0,
            extensions_2: 0,
            mode,
            options: 0,
        }
    }
    pub const fn with_options(mut self, options: u64) -> Self {
        self.options = options;
        self
    }
    pub const fn with_extensions(mut self, extensions: u64) -> Self {
        self.extensions = extensions;
        self
    }
    pub const fn with_extensions_hi(mut self, extensions_hi: u64) -> Self {
        self.extensions_hi = extensions_hi;
        self
    }
    pub const fn with_extensions_2(mut self, extensions_2: u64) -> Self {
        self.extensions_2 = extensions_2;
        self
    }
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct State {
    pub a: u64,
    pub b: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    NeedMore(usize),
    Truncated,
    Invalid,
    Unsupported,
    Profile,
    Operand,
    Range,
    Capacity(usize),
    Scratch(usize),
    Context,
    Unbound,
    Overlap,
    Alignment,
    Overflow,
}
pub type Result<T> = core::result::Result<T, Error>;
impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NeedMore(n) => write!(f, "need at least {n} additional input bytes"),
            Self::Capacity(n) => write!(f, "output requires {n} bytes"),
            Self::Scratch(n) => write!(f, "scratch storage requires {n} entries"),
            Self::Truncated => f.write_str("incomplete final input"),
            Self::Invalid => f.write_str("invalid encoding"),
            Self::Unsupported => f.write_str("operation is unsupported"),
            Self::Profile => f.write_str("incompatible target profile"),
            Self::Operand => f.write_str("invalid operand combination"),
            Self::Range => f.write_str("value does not fit the encoding"),
            Self::Context => f.write_str("missing or inconsistent instruction context"),
            Self::Unbound => f.write_str("unbound label"),
            Self::Overlap => f.write_str("ambiguous address range or duplicate label"),
            Self::Alignment => f.write_str("invalid alignment"),
            Self::Overflow => f.write_str("arithmetic overflow"),
        }
    }
}
impl core::error::Error for Error {}
#[inline]
pub fn require(bytes: &[u8], len: usize, final_input: bool) -> Result<()> {
    if bytes.len() >= len {
        Ok(())
    } else if final_input {
        Err(Error::Truncated)
    } else {
        Err(Error::NeedMore(len - bytes.len()))
    }
}
pub fn emit(out: &mut [u8], bytes: &[u8]) -> Result<usize> {
    out.get_mut(..bytes.len())
        .ok_or(Error::Capacity(bytes.len()))?
        .copy_from_slice(bytes);
    Ok(bytes.len())
}
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Flow {
    #[default]
    Next,
    Branch,
    Conditional,
    Call,
    Return,
    Indirect,
    Trap,
    Stop,
}
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Memory {
    pub base: u16,
    pub index: u16,
    pub scale: u8,
    pub displacement: i64,
    pub width: u16,
    pub target: Option<u64>,
}
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub enum Operand<'a> {
    #[default]
    None,
    Reg(u16),
    Imm(u64),
    Signed(i64),
    Target(u64),
    Mem(Memory),
    Bytes(&'a [u8]),
    Index(u32),
    Depth(u32),
}
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Effects {
    pub read: u32,
    pub written: u32,
    pub cleared: u32,
    pub set: u32,
    pub undefined: u32,
    pub reads: u8,
    pub writes: u8,
    pub pop: Option<u16>,
    pub push: Option<u16>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Instruction<'a> {
    pub profile: Profile,
    pub ip: u64,
    pub bytes: &'a [u8],
    pub advance: u64,
    pub opcode_offset: usize,
    pub code: u32,
    pub mnemonic: &'static str,
    pub operands: [Operand<'a>; 5],
    pub modifiers: u64,
    pub flow: Flow,
    pub effects: Effects,
    pub available: bool,
}
impl<'a> Instruction<'a> {
    pub const fn new(
        profile: Profile,
        ip: u64,
        bytes: &'a [u8],
        code: u32,
        mnemonic: &'static str,
    ) -> Self {
        Self {
            profile,
            ip,
            bytes,
            advance: bytes.len() as u64,
            opcode_offset: 0,
            code,
            mnemonic,
            operands: [Operand::None; 5],
            modifiers: 0,
            flow: Flow::Next,
            effects: Effects {
                read: 0,
                written: 0,
                cleared: 0,
                set: 0,
                undefined: 0,
                reads: 0,
                writes: 0,
                pop: None,
                push: None,
            },
            available: true,
        }
    }
    #[inline]
    pub fn operands(&self) -> &[Operand<'a>] {
        &self.operands[..self
            .operands
            .iter()
            .position(|o| matches!(o, Operand::None))
            .unwrap_or(5)]
    }
    pub const fn code(&self) -> u32 {
        self.code
    }
    pub const fn mnemonic(&self) -> &'static str {
        self.mnemonic
    }
    pub const fn rflags(&self) -> Effects {
        self.effects
    }
}

/// A compact index entry. Form IDs are local to the stream's profile.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Summary {
    pub position: usize,
    pub ip: u64,
    pub len: usize,
    pub advance: u64,
    pub code: u32,
    pub flow: Flow,
    pub available: bool,
}

impl Summary {
    #[inline]
    pub fn from_instruction(i: &Instruction<'_>, position: usize) -> Self {
        Self {
            position,
            ip: i.ip,
            len: i.bytes.len(),
            advance: i.advance,
            code: i.code,
            flow: i.flow,
            available: i.available,
        }
    }
}

impl TryFrom<u16> for Target {
    type Error = Error;
    fn try_from(value: u16) -> Result<Self> {
        match value {
            1 => Ok(Self::X86),
            2 => Ok(Self::Arm),
            3 => Ok(Self::Mips),
            4 => Ok(Self::Power),
            5 => Ok(Self::Evm),
            6 => Ok(Self::Lua),
            7 => Ok(Self::CPython),
            8 => Ok(Self::Wasm),
            9 => Ok(Self::Cil),
            _ => Err(Error::Unsupported),
        }
    }
}

/// Bounded UTF-8 sink. Continues counting when short, never splits a code point.
pub struct Buffer<'a> {
    out: &'a mut [u8],
    len: usize,
    required: usize,
}
impl<'a> Buffer<'a> {
    pub fn new(out: &'a mut [u8]) -> Self {
        Self {
            out,
            len: 0,
            required: 0,
        }
    }
    pub fn finish(self) -> Result<&'a str> {
        if self.required > self.len {
            return Err(Error::Capacity(self.required));
        }
        core::str::from_utf8(&self.out[..self.len]).map_err(|_| Error::Invalid)
    }
}
impl core::fmt::Write for Buffer<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        self.required = self.required.checked_add(s.len()).ok_or(core::fmt::Error)?;
        if self.required <= self.out.len() {
            self.out[self.len..self.required].copy_from_slice(s.as_bytes());
            self.len = self.required;
        }
        Ok(())
    }
}
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub enum Syntax {
    #[default]
    Default,
    Intel,
    Gas,
    Nasm,
    Masm,
    Fast,
}
