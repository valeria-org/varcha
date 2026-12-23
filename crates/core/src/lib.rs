//! Shared types for the Varcha instruction toolkit.
//!
//! Every backend decodes into, encodes from and formats the same
//! [`Instruction`] record, configured by a [`Profile`] and reporting failures
//! as [`Error`]. The facade crate `varcha` re-exports these types; depend on
//! this crate directly only when writing a backend or a consumer that must
//! not pull in any target.
//!
//! Register IDs, form IDs ([`Instruction::code`]), modifier bits and effect
//! masks are target-specific. Each backend documents its own assignments.
//!
//! # Examples
//!
//! Build a record by hand, as a backend or a typed constructor does, and
//! check the operand contract:
//!
//! ```
//! use varcha_core::{Flow, Instruction, Operand, Profile, Target};
//!
//! let profile = Profile::new(Target::X86, 64);
//! // The form ID (here 0) is assigned by the backend.
//! let mut i = Instruction::new(profile, 0x1000, &[0xc3], 0, "ret");
//! i.flow = Flow::Return;
//! assert_eq!(i.advance, 1);
//! assert!(i.operands().is_empty());
//! i.operands[0] = Operand::Imm(8);
//! assert_eq!(i.operands(), &[Operand::Imm(8)]);
//! ```
//!
//! Write into caller storage without allocating:
//!
//! ```
//! use core::fmt::Write;
//! use varcha_core::{Buffer, Error};
//!
//! let mut storage = [0u8; 8];
//! let mut out = Buffer::new(&mut storage);
//! write!(out, "nop").unwrap();
//! assert_eq!(out.finish(), Ok("nop"));
//!
//! let mut small = [0u8; 2];
//! let mut out = Buffer::new(&mut small);
//! write!(out, "nop").unwrap();
//! assert_eq!(out.finish(), Err(Error::Capacity(3)));
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]
#[cfg(feature = "format")]
pub mod printing;
mod traits;
pub use traits::*;
/// Native and bytecode instruction sets.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u16)]
#[non_exhaustive]
pub enum Target {
    /// x86 in 16-, 32- or 64-bit mode, selected by [`Profile::mode`].
    X86 = 1,
    /// Arm: A64 (`mode` 64), A32 (`mode` 32), and T32/Thumb (`mode` 16,
    /// covering 16-bit and 32-bit Thumb encodings).
    Arm = 2,
    /// MIPS (`mode` 32 or 64, including MIPS16e/MIPS16e2 and microMIPS options).
    Mips = 3,
    /// Power ISA and PowerPC (`mode` 32 or 64, including POWER10 prefixed and VLE options).
    Power = 4,
    /// Ethereum Virtual Machine bytecode, versioned by fork in [`Profile::mode`].
    Evm = 5,
    /// Lua and LuaJIT bytecode dialects, selected by [`Profile::mode`].
    Lua = 6,
    /// CPython bytecode versions, selected by [`Profile::mode`].
    CPython = 7,
    /// WebAssembly bytecode (`mode` 1).
    Wasm = 8,
    /// Common Intermediate Language (ECMA-335 `mode` 335 and pinned Mono
    /// private-opcode dialects).
    Cil = 9,
    /// RISC-V (`mode` 32 for RV32, `mode` 64 for RV64).
    Riscv = 10,
}
/// The configuration of one decode, encode or format request: the target,
/// its mode and four independent words of target-local feature bits.
///
/// [`Profile::new`] starts with every feature word clear. Each backend
/// exports a `DEFAULT` profile and a `check_profile` function that validates
/// the mode and every word, returning [`Error::Profile`] for an unsupported
/// mode or an incompatible combination and [`Error::Unsupported`] for another
/// target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Profile {
    /// Instruction set decoded or encoded under this profile.
    pub target: Target,
    /// Additional target-local features. Zero for targets without extensions.
    pub extensions: u64,
    /// Second target-local extension word, independent of `extensions`. Defaults to zero.
    pub extensions_1: u64,
    /// Third target-local extension word. Independent of options and the first two masks.
    pub extensions_2: u64,
    /// Execution mode in bits or dialect selector: 16, 32 or 64 for x86; 16,
    /// 32 or 64 for Arm (Thumb, A32, A64); 32 or 64 for MIPS and Power; fork
    /// ID for EVM; dialect ID for Lua; minor version for CPython; 1 for
    /// WebAssembly; 335 or a Mono snapshot ID for CIL; and 32 or 64 for
    /// RISC-V.
    pub mode: u32,
    /// Target-local feature and option bits, independent of the extension words.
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
            Target::Arm if self.mode != 64 => next & 0xffff_ffff,
            Target::Mips | Target::Power if self.mode != 64 => next & 0xffff_ffff,
            Target::Riscv if self.mode == 32 => next & 0xffff_ffff,
            _ => next,
        }
    }
    /// A profile for `target` in `mode` with all four feature words clear.
    /// Use the backend's `DEFAULT` profile for the usual feature set.
    pub const fn new(target: Target, mode: u32) -> Self {
        Self {
            target,
            extensions: 0,
            extensions_1: 0,
            extensions_2: 0,
            mode,
            options: 0,
        }
    }
    /// This profile with [`options`](Profile::options) replaced.
    pub const fn with_options(mut self, options: u64) -> Self {
        self.options = options;
        self
    }
    /// This profile with [`extensions`](Profile::extensions) replaced.
    pub const fn with_extensions(mut self, extensions: u64) -> Self {
        self.extensions = extensions;
        self
    }
    /// This profile with [`extensions_1`](Profile::extensions_1) replaced.
    pub const fn with_extensions_1(mut self, extensions_1: u64) -> Self {
        self.extensions_1 = extensions_1;
        self
    }
    /// This profile with [`extensions_2`](Profile::extensions_2) replaced.
    pub const fn with_extensions_2(mut self, extensions_2: u64) -> Self {
        self.extensions_2 = extensions_2;
        self
    }
}
/// Decoder state carried from one instruction to the next.
///
/// Pass the state returned by one decode to the next decode of the same
/// stream, and [`State::default`] at the start. The fields are target-defined.
/// Thumb uses `a` for IT predicate state and `b` for MVE VPT state; MIPS
/// carries pending delay-slot state; x86 and CIL return the state unchanged;
/// and A64, A32 and Power reject nondefault state with [`Error::Context`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct State {
    /// First target-defined state word.
    pub a: u64,
    /// Second target-defined state word.
    pub b: u64,
}
/// Every failure reported by the toolkit. [`Display`](core::fmt::Display)
/// gives a short lowercase description.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The input ends inside an instruction and more input may follow. The
    /// value is the minimum number of additional bytes required. Retry with
    /// the same profile, address and state once more bytes are available.
    NeedMore(usize),
    /// The final input ends inside an instruction.
    Truncated,
    /// The bytes do not form an instruction of the target, or text is not
    /// valid UTF-8.
    Invalid,
    /// The target or operation is not supported, for example a target ID
    /// that names no backend.
    Unsupported,
    /// The profile's mode or feature combination is not valid for its target.
    Profile,
    /// The operands do not form a valid instruction, or a form cannot be
    /// represented exactly.
    Operand,
    /// A value, displacement or position does not fit the encoding or the
    /// input.
    Range,
    /// The output buffer is too small. The value is the number of bytes
    /// required.
    Capacity(usize),
    /// Caller-supplied scratch storage is too small. The value is the number
    /// of entries required.
    Scratch(usize),
    /// Context needed by the request is missing or inconsistent, such as a
    /// decoder state, a stateful group or an instruction that cannot move.
    Context,
    /// A label is referenced but never bound.
    Unbound,
    /// Address ranges are ambiguous or a label is bound twice.
    Overlap,
    /// An address, position or target is not suitably aligned, for example
    /// a position inside an instruction.
    Alignment,
    /// An arithmetic computation overflowed.
    Overflow,
}
/// The result type of every fallible operation, with [`Error`] as the error.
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
/// Check that `bytes` holds at least `len` bytes.
///
/// # Errors
///
/// When it is shorter, returns [`Error::Truncated`] if `final_input` is set
/// and otherwise [`Error::NeedMore`] with the number of missing bytes.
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
/// Copy `bytes` to the start of `out` and return the number of bytes written.
///
/// # Errors
///
/// Returns [`Error::Capacity`] with `bytes.len()` when `out` is shorter, and
/// then leaves `out` unchanged.
pub fn emit(out: &mut [u8], bytes: &[u8]) -> Result<usize> {
    out.get_mut(..bytes.len())
        .ok_or(Error::Capacity(bytes.len()))?
        .copy_from_slice(bytes);
    Ok(bytes.len())
}
/// Structural control flow of an instruction. Decoders populate it even
/// without the `info` feature. It describes the decoded form and can be stale
/// after an edit.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Flow {
    /// Execution continues with the next instruction.
    #[default]
    Next,
    /// An unconditional jump, such as x86 JMP rel or A64 B.
    Branch,
    /// A conditional branch, which may also continue with the next instruction.
    Conditional,
    /// A call, direct or indirect.
    Call,
    /// A return, such as x86 RET or IRET.
    Return,
    /// An unconditional jump to a computed target, such as x86 JMP r/m.
    Indirect,
    /// A trap or software interrupt, such as x86 INT3, INT n or UD2.
    Trap,
    /// Execution stops, as with x86 HLT.
    Stop,
}
/// A memory operand: `base + index * scale + displacement`.
///
/// Register IDs are target-specific and zero means the component is absent.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Memory {
    /// Base register ID, or zero for none.
    pub base: u16,
    /// Index register ID, or zero for none.
    pub index: u16,
    /// Multiplier applied to the index register. x86 keeps the encoded
    /// SIB scale (1, 2, 4 or 8) even when no index is selected.
    pub scale: u8,
    /// Signed displacement added to the address, in bytes.
    pub displacement: i64,
    /// Size of the accessed memory in bits. Zero when the operand transfers
    /// no data, such as a prefetch, or its size is not fixed.
    pub width: u16,
    /// Absolute address of a PC-relative operand, such as x86 RIP-relative
    /// addressing, computed from the instruction address. `None` otherwise.
    pub target: Option<u64>,
}
/// One explicit operand of an [`Instruction`].
///
/// Explicit operands are contiguous from slot zero and followed by
/// [`Operand::None`]. Register IDs are target-specific.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub enum Operand<'a> {
    /// No operand. Marks the end of the explicit operands.
    #[default]
    None,
    /// A register, by target-specific ID.
    Reg(u16),
    /// An unsigned or zero-extended immediate.
    Imm(u64),
    /// A sign-extended immediate.
    Signed(i64),
    /// An absolute branch, call or address target. Decoders resolve a
    /// relative displacement against the instruction address.
    Target(u64),
    /// A memory operand.
    Mem(Memory),
    /// A variable-length table borrowed from the input.
    Bytes(&'a [u8]),
    /// A small numbered field that is neither a register nor an immediate,
    /// such as a coprocessor number or a raw register-field index.
    Index(u32),
    /// A structured nesting depth, used by stack-machine targets.
    Depth(u32),
}
/// Flag and operand effects of an instruction.
///
/// Flag masks use target-specific bit positions, such as the architectural
/// RFLAGS bits on x86. Backends fill them under the `info` feature, and some
/// populate selected effects in minimal builds.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Effects {
    /// Flags the instruction reads.
    pub read: u32,
    /// Flags the instruction writes with a computed value.
    pub written: u32,
    /// Flags the instruction clears.
    pub cleared: u32,
    /// Flags the instruction sets to one.
    pub set: u32,
    /// Flags the instruction leaves architecturally undefined.
    pub undefined: u32,
    /// Explicit operands the instruction reads. Bit `n` stands for operand slot `n`.
    pub reads: u8,
    /// Explicit operands the instruction writes. Bit `n` stands for operand slot `n`.
    pub writes: u8,
    /// Evaluation-stack entries consumed, for stack-machine targets such as
    /// CIL. `None` when unknown or on register machines.
    pub pop: Option<u16>,
    /// Evaluation-stack entries produced, for stack-machine targets such as
    /// CIL. `None` when unknown or on register machines.
    pub push: Option<u16>,
}
/// The complete, expanded form of one instruction: the interchange record
/// for decoding, encoding, formatting and layout.
///
/// Decoders return it borrowing the encoded bytes. A constructed instruction
/// has an empty [`bytes`](Instruction::bytes) span, and encoders work from the
/// edited fields, not from the span. Flow, effects and names describe the
/// decoded form; decode again after an edit to refresh them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Instruction<'a> {
    /// Profile the instruction was decoded or constructed for.
    pub profile: Profile,
    /// Address of the first byte of the instruction.
    pub ip: u64,
    /// The encoded bytes, borrowed from the input. Empty for a constructed
    /// instruction.
    pub bytes: &'a [u8],
    /// Distance in bytes from this instruction's address to the next one.
    pub advance: u64,
    /// Offset of the opcode byte within [`bytes`](Instruction::bytes), after
    /// any prefixes.
    pub opcode_offset: usize,
    /// Form ID, scoped by target and profile. A published ID keeps its
    /// meaning in later releases.
    pub code: u32,
    /// Mnemonic of the form.
    pub mnemonic: &'static str,
    /// Explicit operands, contiguous from slot zero and padded with
    /// [`Operand::None`]. Read them through [`Instruction::operands`].
    pub operands: [Operand<'a>; 5],
    /// Target-specific modifier bits, such as prefixes and encoding choices.
    pub modifiers: u64,
    /// Structural control flow.
    pub flow: Flow,
    /// Flag and operand effects.
    pub effects: Effects,
    /// Whether the form is available on [`profile`](Instruction::profile).
    /// A recognized form can decode structurally and still be unavailable.
    pub available: bool,
}
impl<'a> Instruction<'a> {
    /// A record for `bytes` at `ip` with form ID `code` and the given
    /// mnemonic. [`advance`](Instruction::advance) is `bytes.len()`, there are
    /// no operands, modifiers or effects, the flow is [`Flow::Next`] and the
    /// form is available.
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
    /// The explicit operands: the slots before the first [`Operand::None`].
    #[inline]
    pub fn operands(&self) -> &[Operand<'a>] {
        &self.operands[..self
            .operands
            .iter()
            .position(|o| matches!(o, Operand::None))
            .unwrap_or(5)]
    }
    /// The form ID, [`code`](Instruction::code).
    pub const fn code(&self) -> u32 {
        self.code
    }
    /// The mnemonic, [`mnemonic`](Instruction::mnemonic).
    pub const fn mnemonic(&self) -> &'static str {
        self.mnemonic
    }
    /// A copy of the [`effects`](Instruction::effects) record.
    pub const fn effects(&self) -> Effects {
        self.effects
    }
}

/// A compact index entry. Form IDs are local to the stream's profile.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Summary {
    /// Offset of the instruction's first byte in the stream input.
    pub position: usize,
    /// Address of the instruction.
    pub ip: u64,
    /// Length of the encoding in bytes.
    pub len: usize,
    /// Distance in bytes to the next instruction's address.
    pub advance: u64,
    /// Form ID.
    pub code: u32,
    /// Structural control flow.
    pub flow: Flow,
    /// Whether the form is available on the stream's profile.
    pub available: bool,
}

impl Summary {
    /// The summary of a decoded instruction found at `position` in the input.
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
            10 => Ok(Self::Riscv),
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
    /// An empty sink that writes into `out`.
    pub fn new(out: &'a mut [u8]) -> Self {
        Self {
            out,
            len: 0,
            required: 0,
        }
    }
    /// The text written so far.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Capacity`] with the total number of bytes written when
    /// they did not all fit, and [`Error::Invalid`] if the stored prefix is
    /// not valid UTF-8.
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
/// Listing dialect. Only x86 has dialects: A64 formats every syntax as
/// [`Syntax::Default`].
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub enum Syntax {
    /// The target's default listing. On x86 it is lowercase text in Intel
    /// operand order.
    #[default]
    Default,
    /// x86 Intel syntax for assemblers. It differs from `Default` where
    /// reassembly needs it, such as explicit `{vex}` and `{evex}` prefixes.
    Intel,
    /// x86 GNU assembler (AT&T) syntax: reversed operands, register and
    /// immediate sigils and width suffixes.
    Gas,
    /// x86 NASM syntax.
    Nasm,
    /// x86 Microsoft MASM syntax.
    Masm,
    /// x86 compact listing: no space after separators, hexadecimal suffixes
    /// and shortened memory expressions. The fastest formatting path.
    Fast,
}
