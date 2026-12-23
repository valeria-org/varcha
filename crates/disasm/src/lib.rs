#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]
//! Feature-selected, zero-allocation instruction streams.
//!
//! This facade re-exports the shared types of `varcha-core`, the enabled
//! backends (`x86`, `arm`, `mips`, `power`, `cil`, `evm`, `lua`, `cpython`, `wasm`, `riscv`),
//! and adds streams, runtime dispatch, snapshots, layout and relocation. No
//! target is enabled by default: select individual targets or `targets`, and
//! the `format`, `info`, `encode`, `asm` and `relocate` operations, or `all`.
//! Nothing allocates unless `alloc` or `std` is enabled.
//!
//! Decode with a [`Decoder`], [`visit`] or [`step`]; read compact views with
//! [`CompactStream`] or [`visit_compact`]; read owned records with
//! [`visit_records`]; and, with a target enabled, choose the target at run
//! time with `NativeDecoder`. All streams share the cursor contract of
//! [`Checkpoint`]: a failure leaves the cursor on the first instruction that
//! was not accepted.
//!
//! # Examples
//!
//! Decode and format x86-64 code (features `x86` and `format`):
//!
//! ```
//! # #[cfg(all(feature = "x86", feature = "format"))]
//! # {
//! use varcha::{Decoder, Syntax, format_into, x86};
//!
//! let code = [0x48, 0x89, 0xd8, 0xc3];
//! let mut decoder = Decoder::with_ip(x86::DEFAULT, &code, 0x1000)?;
//! let mov = decoder.try_decode()?.unwrap();
//! let mut text = [0u8; 64];
//! assert_eq!(format_into(&mov, Syntax::Intel, &mut text)?, "mov rax, rbx");
//! let ret = decoder.try_decode()?.unwrap();
//! assert_eq!((ret.ip, ret.mnemonic), (0x1003, "ret"));
//! assert!(decoder.try_decode()?.is_none());
//! # }
//! # Ok::<(), varcha::Error>(())
//! ```
//!
//! Edit a decoded instruction and encode it again (features `x86` and
//! `encode`):
//!
//! ```
//! # #[cfg(all(feature = "x86", feature = "encode"))]
//! # {
//! use varcha::{Decoder, Operand, encode, x86};
//!
//! let jmp = Decoder::with_ip(x86::DEFAULT, &[0xeb, 0x10], 0x1000)?
//!     .try_decode()?
//!     .unwrap();
//! assert_eq!(jmp.operands(), &[Operand::Target(0x1012)]);
//! let mut edited = jmp.edit();
//! edited.operands[0] = Operand::Target(0x1000);
//! let mut out = [0u8; 15];
//! let len = encode(&edited, 0x1000, &mut out)?;
//! assert_eq!(&out[..len], &[0xeb, 0xfe]);
//! # }
//! # Ok::<(), varcha::Error>(())
//! ```
//!
//! Stream owned records from a decoder chosen at run time (feature `x86`):
//!
//! ```
//! # #[cfg(feature = "x86")]
//! # {
//! use varcha::{Checkpoint, NativeDecoder, visit_records, x86};
//!
//! let decoder = NativeDecoder::new(x86::DEFAULT)?;
//! let mut at = Checkpoint::default();
//! let mut names = [""; 2];
//! let count = visit_records(&decoder, &[0x90, 0xc3], &mut at, true, usize::MAX, |at, r| {
//!     names[at.position] = r.mnemonic();
//!     Ok(())
//! })?;
//! assert_eq!((count, names), (2, ["nop", "ret"]));
//! assert_eq!(at.position, 2);
//! # }
//! # Ok::<(), varcha::Error>(())
//! ```
//!
//! Move code to a new address (features `x86` and `relocate`). The short
//! jump no longer reaches its target and is widened:
//!
//! ```
//! # #[cfg(all(feature = "x86", feature = "relocate"))]
//! # {
//! use varcha::{CodeBlock, Mapping, Statement, relocate, x86};
//!
//! let code = CodeBlock {
//!     profile: x86::DEFAULT,
//!     bytes: &[0xeb, 0x10, 0xc3],
//!     ip: 0x1000,
//!     base: 0x2000,
//! };
//! let mut slots = [Statement::Data(&[]); 2];
//! let mut map = [Mapping::default(); 2];
//! let mut out = [0u8; 8];
//! let moved = relocate(code, &mut slots, &mut map, &mut out).map_err(|f| f.reason)?;
//! assert_eq!(&out[..moved.bytes], &[0xe9, 0x0d, 0xf0, 0xff, 0xff, 0xc3]);
//! # }
//! # Ok::<(), varcha::Error>(())
//! ```
//!
//! Assemble a block with labels (features `x86` and `asm`):
//!
//! ```
//! # #[cfg(all(feature = "x86", feature = "asm"))]
//! # {
//! use varcha::x86::{Assembler, Register};
//! use varcha::{Mapping, Statement, assemble, x86};
//!
//! let mut slots = [Statement::Data(&[]); 4];
//! let mut a = Assembler::with_storage(x86::DEFAULT, &mut slots)?;
//! let done = a.label()?;
//! a.jz(done)?;
//! a.mov(Register::RCX, Register::RAX)?;
//! a.bind(done)?;
//! a.ret()?;
//! let mut map = [Mapping::default(); 4];
//! let mut out = [0u8; 16];
//! let len = assemble(&[a.block(0x1000)], &mut map, &mut out)?;
//! assert_eq!(&out[..len], &[0x74, 0x03, 0x48, 0x89, 0xc1, 0xc3]);
//! # }
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(feature = "std")]
extern crate std;
#[cfg(all(feature = "arm", feature = "asm"))]
mod arm_asm;
#[cfg(all(
    feature = "asm",
    any(
        feature = "arm",
        feature = "x86",
        feature = "mips",
        feature = "power",
        feature = "cil",
        feature = "evm",
        feature = "lua",
        feature = "cpython",
        feature = "wasm",
        feature = "riscv"
    )
))]
mod block_asm;
#[cfg(all(
    feature = "asm",
    any(
        feature = "arm",
        feature = "x86",
        feature = "mips",
        feature = "power",
        feature = "cil",
        feature = "evm",
        feature = "lua",
        feature = "cpython",
        feature = "wasm",
        feature = "riscv"
    )
))]
pub use block_asm::Builder as BlockAssembler;
#[cfg(all(feature = "cil", feature = "asm"))]
mod cil_asm;
#[cfg(all(feature = "cpython", feature = "asm"))]
mod cpython_asm;
#[cfg(all(feature = "evm", feature = "asm"))]
mod evm_asm;
#[cfg(feature = "format")]
mod listing;
#[cfg(all(feature = "lua", feature = "asm"))]
mod lua_asm;
#[cfg(all(feature = "mips", feature = "asm"))]
mod mips_asm;
#[cfg(all(feature = "mips", feature = "asm"))]
pub use mips_asm::Assembler as MipsAssembler;
#[cfg(all(feature = "power", feature = "asm"))]
mod power_asm;
#[cfg(all(feature = "power", feature = "asm"))]
pub use power_asm::Assembler as PowerAssembler;
#[cfg(all(feature = "riscv", feature = "asm"))]
mod riscv_asm;
#[cfg(all(feature = "wasm", feature = "asm"))]
mod wasm_asm;
#[cfg(feature = "arm")]
pub mod arm {
    //! A64 operations and profile-specific assembly over the common layout engine.
    #[cfg(feature = "asm")]
    pub use crate::arm_asm::*;
    pub use ::arm::*;
}
#[cfg(feature = "cil")]
pub mod cil {
    //! ECMA-335 instructions, container metadata, compact records, and block assembly.
    #[cfg(feature = "asm")]
    pub use crate::cil_asm::*;
    pub use ::cil::*;
}
#[cfg(feature = "cpython")]
pub mod cpython {
    //! CPython 3.11/3.12 wordcode, adaptive metadata, compact records, and block assembly.
    #[cfg(feature = "asm")]
    pub use crate::cpython_asm::*;
    pub use ::cpython::*;
}
#[cfg(feature = "evm")]
pub mod evm {
    //! Legacy EVM bytecode, EOF helpers, compact records, and block assembly.
    #[cfg(feature = "asm")]
    pub use crate::evm_asm::*;
    pub use ::evm::*;
}
#[cfg(feature = "format")]
pub use listing::*;
#[cfg(feature = "lua")]
pub mod lua {
    //! PUC Lua and LuaJIT bytecode, chunk parsing, compact records, and block assembly.
    #[cfg(feature = "asm")]
    pub use crate::lua_asm::*;
    pub use ::lua::*;
}
#[cfg(feature = "mips")]
pub mod mips {
    //! MIPS32/64, microMIPS, and MIPS16e/MIPS16e2 instructions, compact records, and block assembly.
    #[cfg(feature = "asm")]
    pub use crate::mips_asm::*;
    pub use ::varcha_mips::*;
}
#[cfg(feature = "power")]
pub mod power {
    //! Classic Power/PowerPC, POWER8–10, VMX/VSX/MMA, VLE instructions, compact records, and block assembly.
    #[cfg(feature = "asm")]
    pub use crate::power_asm::*;
    pub use ::varcha_power::*;
}
#[cfg(feature = "riscv")]
pub mod riscv {
    //! RISC-V (`RV32`/`RV64`) instructions, compact records, and block assembly.
    #[cfg(feature = "asm")]
    pub use crate::riscv_asm::*;
    pub use ::riscv::*;
}
pub use varcha_core::*;
mod compact;
mod diagnostic;
pub use diagnostic::{Diagnostic, diagnose};
#[cfg(any(
    feature = "x86",
    feature = "arm",
    feature = "mips",
    feature = "power",
    feature = "cil",
    feature = "evm",
    feature = "lua",
    feature = "cpython",
    feature = "wasm",
    feature = "riscv"
))]
mod native;
pub use compact::{CompactReader, CompactStream, CompactView, visit_compact};
#[cfg(any(
    feature = "x86",
    feature = "arm",
    feature = "mips",
    feature = "power",
    feature = "cil",
    feature = "evm",
    feature = "lua",
    feature = "cpython",
    feature = "wasm",
    feature = "riscv"
))]
pub use native::{NativeDecoder, NativeView};
mod records;
#[cfg(any(
    feature = "x86",
    feature = "arm",
    feature = "mips",
    feature = "power",
    feature = "cil",
    feature = "evm",
    feature = "lua",
    feature = "cpython",
    feature = "wasm",
    feature = "riscv"
))]
pub use records::NativeRecord;
#[cfg(feature = "arm")]
pub use records::arm_effects;
#[cfg(feature = "cil")]
pub use records::cil_effects;
#[cfg(feature = "cpython")]
pub use records::cpython_effects;
#[cfg(feature = "evm")]
pub use records::evm_effects;
#[cfg(feature = "lua")]
pub use records::lua_effects;
#[cfg(feature = "mips")]
pub use records::mips_effects;
#[cfg(feature = "power")]
pub use records::power_effects;
#[cfg(all(feature = "riscv", feature = "info"))]
pub use records::riscv_effects;
#[cfg(all(feature = "wasm", feature = "info"))]
pub use records::wasm_effects;
#[cfg(feature = "x86")]
pub use records::x86_effects;
pub use records::{RecordReader, visit_records};
mod profiles;
pub use profiles::{
    named_profile, presets, profile_extensions, profile_extensions_1, profile_extensions_2,
    profile_options,
};
#[cfg(feature = "wasm")]
pub mod wasm {
    //! WebAssembly operators, module helpers, compact records, and block assembly.
    #[cfg(feature = "asm")]
    pub use crate::wasm_asm::*;
    pub use ::wasm::*;
}
#[cfg(all(feature = "x86", feature = "asm"))]
mod x86_asm;
#[cfg(feature = "x86")]
pub mod x86 {
    //! Typed x86 operations and profile-specific assembly over the common layout engine.
    #[cfg(feature = "asm")]
    pub use crate::x86_asm::*;
    pub use ::x86::*;
}

#[cfg(feature = "layout")]
mod layout;
#[cfg(feature = "layout")]
pub use layout::*;
#[cfg(feature = "relocate")]
mod relocate;
#[cfg(feature = "relocate")]
pub use relocate::*;

/// A backend's decode function: profile, input, instruction address, incoming
/// state and finality, returning the instruction and the outgoing state.
/// Every backend's `decode` has this shape.
pub type Step = for<'a> fn(Profile, &'a [u8], u64, State, bool) -> Result<(Instruction<'a>, State)>;
/// The default profile and decode function of `target`.
///
/// # Errors
///
/// Returns [`Error::Unsupported`] when the target's feature is not enabled.
pub fn backend(target: Target) -> Result<(Profile, Step)> {
    #[allow(unreachable_patterns)]
    match target {
        #[cfg(feature = "x86")]
        Target::X86 => Ok((x86::DEFAULT, x86::decode)),
        #[cfg(feature = "arm")]
        Target::Arm => Ok((arm::DEFAULT, arm::decode)),
        #[cfg(feature = "mips")]
        Target::Mips => Ok((mips::DEFAULT, mips::decode)),
        #[cfg(feature = "power")]
        Target::Power => Ok((power::DEFAULT, power::decode)),
        #[cfg(feature = "evm")]
        Target::Evm => Ok((evm::DEFAULT, evm::decode)),
        #[cfg(feature = "lua")]
        Target::Lua => Ok((lua::DEFAULT, lua::decode)),
        #[cfg(feature = "cpython")]
        Target::CPython => Ok((cpython::DEFAULT, cpython::decode)),
        #[cfg(feature = "wasm")]
        Target::Wasm => Ok((wasm::DEFAULT, wasm::decode)),
        #[cfg(feature = "cil")]
        Target::Cil => Ok((cil::DEFAULT, cil::decode)),
        #[cfg(feature = "riscv")]
        Target::Riscv => Ok((riscv::DEFAULT, riscv::decode)),
        _ => Err(Error::Unsupported),
    }
}
/// The default profile of `target`, such as `x86::DEFAULT` or `arm::DEFAULT`.
///
/// # Errors
///
/// Returns [`Error::Unsupported`] when the target's feature is not enabled.
pub fn default_profile(target: Target) -> Result<Profile> {
    Ok(backend(target)?.0)
}
/// Check the extra feature bits independently of input availability.
/// The backend validates mode and instruction-specific restrictions.
#[inline]
pub fn check_extensions(p: Profile) -> Result<()> {
    let (mask, mask_hi, mask_2) = match p.target {
        #[cfg(feature = "x86")]
        Target::X86 => (
            x86::EXTENSION_MASK,
            x86::EXTENSION_1_MASK,
            x86::EXTENSION_2_MASK,
        ),
        #[cfg(feature = "arm")]
        Target::Arm => (arm::ext::MASK, arm::EXTENSIONS_1, 0),
        #[cfg(feature = "riscv")]
        Target::Riscv => (riscv::ext::MASK, 0, 0),
        _ => (0, 0, 0),
    };
    if p.extensions & !mask != 0 || p.extensions_1 & !mask_hi != 0 || p.extensions_2 & !mask_2 != 0
    {
        Err(Error::Profile)
    } else {
        Ok(())
    }
}
/// Validate a complete profile independently of any instruction bytes.
/// This checks target support, mode and incompatible feature combinations.
/// Use [check_extensions] for just the known extension bits.
pub fn check_profile(p: Profile) -> Result<()> {
    match p.target {
        #[cfg(feature = "x86")]
        Target::X86 => x86::check_profile(p),
        #[cfg(feature = "arm")]
        Target::Arm => arm::check_profile(p),
        #[cfg(feature = "mips")]
        Target::Mips => mips::check_profile(p),
        #[cfg(feature = "power")]
        Target::Power => power::check_profile(p),
        #[cfg(feature = "cil")]
        Target::Cil => cil::check_profile(p),
        #[cfg(feature = "evm")]
        Target::Evm => evm::check_profile(p),
        #[cfg(feature = "lua")]
        Target::Lua => lua::check_profile(p),
        #[cfg(feature = "cpython")]
        Target::CPython => cpython::check_profile(p),
        #[cfg(feature = "wasm")]
        Target::Wasm => wasm::check_profile(p),
        #[cfg(feature = "riscv")]
        Target::Riscv => riscv::check_profile(p),
        _ => {
            backend(p.target)?;
            check_extensions(p)
        }
    }
}

fn reader(p: Profile) -> Result<Step> {
    check_profile(p)?;
    Ok(backend(p.target)?.1)
}

/// Decode one instruction at the start of `bytes`, dispatching on the
/// profile's target.
///
/// `ip` is the instruction's address and `state` the state returned by the
/// previous step (the default at the start). `final_input` says whether more
/// bytes can follow. The instruction borrows a nonempty prefix of `bytes`.
///
/// # Errors
///
/// Empty input reports [`Error::Truncated`] when final and
/// [`Error::NeedMore`]`(1)` otherwise, after checking the profile. Otherwise
/// the backend's decode errors are returned: [`Error::NeedMore`] or
/// [`Error::Truncated`] for an incomplete instruction, [`Error::Invalid`] for
/// an unrecognized encoding, [`Error::Profile`] for an invalid profile and
/// [`Error::Unsupported`] for a target that is not enabled.
pub fn step(
    p: Profile,
    bytes: &[u8],
    ip: u64,
    state: State,
    final_input: bool,
) -> Result<(Instruction<'_>, State)> {
    if bytes.is_empty() {
        check_profile(p)?;
        return Err(if final_input {
            Error::Truncated
        } else {
            Error::NeedMore(1)
        });
    }
    backend(p.target)?.1(p, bytes, ip, state, final_input)
}

/// Immutable proof of origin. Editing yields a separate value without a replay method.
#[derive(Debug, Clone, Copy)]
pub struct Decoded<'a>(Instruction<'a>, Checkpoint);
impl<'a> core::ops::Deref for Decoded<'a> {
    type Target = Instruction<'a>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl<'a> Decoded<'a> {
    /// The stream position, address and state before this instruction.
    pub fn origin(&self) -> Checkpoint {
        self.1
    }
    /// Small value record for indexing a stream without retaining its bytes.
    pub fn summary(&self) -> Summary {
        Summary::from_instruction(self, self.1.position)
    }
    /// Detach the original bytes and stream context without allocating.
    pub fn snapshot(&self) -> Snapshot {
        Snapshot::capture(self.profile, self.1, self.bytes)
    }
    /// Detach the original bytes when they fit inside [`Snapshot`] (at most 15 bytes).
    ///
    /// Returns [`Error::Unsupported`] for variable-length instructions longer than 15
    /// bytes, such as multi-arm CIL `switch` tables or oversized prefix groups.
    pub fn try_snapshot(&self) -> Result<Snapshot> {
        Snapshot::try_capture(self.profile, self.1, self.bytes)
    }
    /// The instruction as a separate, editable value without a replay method.
    /// Encode an edited value with `encode`.
    pub const fn edit(self) -> Instruction<'a> {
        self.0
    }
    /// Copy the original bytes to `out` and return their length.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Context`] when `ip` differs from the original address
    /// and [`Error::Capacity`] when `out` is too short.
    pub fn replay(&self, ip: u64, out: &mut [u8]) -> Result<usize> {
        if self.ip != ip {
            return Err(Error::Context);
        }
        emit(out, self.bytes)
    }
}
/// An owned native instruction span and its original stream context.
///
/// The maximum x86 instruction length is 15 bytes. A64 uses four. Inline
/// storage lets the caller retain a decoded instruction without an allocator
/// or a borrow of the input, cursor or decoder. Expanding a view decodes
/// those bytes again. Replaying a snapshot does not need to decode them.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Snapshot {
    input: [u8; Self::MAX_LEN],
    len: u8,
    profile: Profile,
    at: Checkpoint,
}
impl Snapshot {
    const MAX_LEN: usize = 15;

    // The full decoder enforces the native length limit. A user-supplied
    // CompactReader must also pass the bound check before reaching here.
    fn capture(profile: Profile, at: Checkpoint, bytes: &[u8]) -> Self {
        let mut input = [0; Self::MAX_LEN];
        input[..bytes.len()].copy_from_slice(bytes);
        Self {
            input,
            len: bytes.len() as u8,
            profile,
            at,
        }
    }

    fn try_capture(profile: Profile, at: Checkpoint, bytes: &[u8]) -> Result<Self> {
        if bytes.len() > Self::MAX_LEN {
            return Err(Error::Unsupported);
        }
        Ok(Self::capture(profile, at, bytes))
    }

    /// The profile the instruction was decoded with.
    pub const fn profile(&self) -> Profile {
        self.profile
    }
    /// The stream position, address and state before the instruction.
    pub const fn origin(&self) -> Checkpoint {
        self.at
    }
    /// The retained instruction bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.input[..usize::from(self.len)]
    }

    /// Copy the original bytes at their original IP. For relocation, first
    /// obtain an editable instruction from [Self::view].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Context`] when `ip` differs from the original address
    /// and [`Error::Capacity`] when `out` is too short.
    pub fn replay(&self, ip: u64, out: &mut [u8]) -> Result<usize> {
        if self.at.ip != ip {
            return Err(Error::Context);
        }
        emit(out, self.bytes())
    }

    /// Decode the retained bytes again at their original checkpoint.
    ///
    /// # Errors
    ///
    /// Returns the decode error, or [`Error::Invalid`] when the bytes no
    /// longer decode to exactly one instruction of the retained length.
    pub fn view(&self) -> Result<Decoded<'_>> {
        let (i, _) = step(self.profile, self.bytes(), self.at.ip, self.at.state, true)?;
        if i.bytes.len() != usize::from(self.len) {
            return Err(Error::Invalid);
        }
        Ok(Decoded(i, self.at))
    }
}
/// Position, instruction address and incoming state. Default starts at byte and address zero.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Checkpoint {
    /// Offset in bytes from the start of the stream input.
    pub position: usize,
    /// Address of the instruction at `position`.
    pub ip: u64,
    /// Decoder state before the instruction at `position`.
    pub state: State,
}
/// A stream failure and the checkpoint of the first instruction that was not
/// accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fault {
    /// Where the failed instruction starts.
    pub at: Checkpoint,
    /// Why it failed.
    pub error: Error,
}
impl core::fmt::Display for Fault {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "{} at byte {} (IP {:#x})",
            self.error, self.at.position, self.at.ip
        )
    }
}
impl core::error::Error for Fault {}

/// The mask `Profile::next_ip` applies to the wrapped sum of an address
/// and an advance under `p`, so that a stream can choose it once rather
/// than test the target and mode for every instruction.
#[inline]
fn ip_mask(p: Profile) -> u64 {
    p.next_ip(u64::MAX, 0)
}

// The mask is the whole of `Profile::next_ip`'s rule, for every target
// and mode, valid or not.
#[cfg(test)]
#[test]
fn ip_mask_matches_next_ip() {
    for target in [
        Target::X86,
        Target::Arm,
        Target::Mips,
        Target::Power,
        Target::Evm,
        Target::Lua,
        Target::CPython,
        Target::Wasm,
        Target::Cil,
        Target::Riscv,
    ] {
        for mode in [0, 8, 16, 32, 64, 128] {
            let p = Profile::new(target, mode);
            let mask = ip_mask(p);
            for (ip, advance) in [
                (0, 1),
                (0xffff, 1),
                (0xffff_fffe, 2),
                (u64::MAX, 1),
                (0x1234_5678_9abc, 15),
            ] {
                assert_eq!(p.next_ip(ip, advance), ip.wrapping_add(advance) & mask);
            }
        }
    }
}

impl Checkpoint {
    /// `after` with the address mask of the profile, as `ip_mask` gives
    /// it, and the input after the instruction. The errors are those of
    /// `after`.
    #[inline(always)]
    fn after_masked(
        self,
        mask: u64,
        bytes: &[u8],
        len: usize,
        advance: u64,
        state: State,
    ) -> Result<(Self, &[u8])> {
        if len == 0 {
            return Err(Error::Invalid);
        }
        let Some(rest) = bytes.get(len..) else {
            return Err(Error::Invalid);
        };
        let at = Self {
            position: self.position.checked_add(len).ok_or(Error::Overflow)?,
            ip: self.ip.wrapping_add(advance) & mask,
            state,
        };
        Ok((at, rest))
    }

    #[inline]
    fn after(
        self,
        p: Profile,
        bytes: &[u8],
        len: usize,
        advance: u64,
        state: State,
    ) -> Result<Self> {
        if len == 0 || len > bytes.len() {
            return Err(Error::Invalid);
        }
        Ok(Self {
            position: self.position.checked_add(len).ok_or(Error::Overflow)?,
            ip: p.next_ip(self.ip, advance),
            state,
        })
    }
}

// Let stream consumers project the fields they need without copying the
// complete decoded record across an additional call boundary.
#[inline(always)]
fn decode_at<'a, T>(
    next: Step,
    p: Profile,
    mask: u64,
    bytes: &'a [u8],
    at: Checkpoint,
    final_input: bool,
    project: impl FnOnce(Instruction<'a>, Checkpoint) -> T,
) -> Result<(T, Checkpoint)> {
    #[cfg(feature = "x86")]
    let (i, state) = if p.target == Target::X86 {
        x86::decode(p, bytes, at.ip, at.state, final_input)?
    } else {
        next(p, bytes, at.ip, at.state, final_input)?
    };
    #[cfg(not(feature = "x86"))]
    let (i, state) = next(p, bytes, at.ip, at.state, final_input)?;
    let (after, _) = at.after_masked(mask, bytes, i.bytes.len(), i.advance, state)?;
    Ok((project(i, at), after))
}

/// Visit up to `limit` complete instructions, selecting the backend once.
/// The first byte of `bytes` corresponds to `cursor.position`. A callback
/// error, overflow or incomplete instruction leaves the cursor at the first
/// uncommitted byte. Resume by passing that suffix and any newly arrived bytes.
/// Empty non-final input requests one byte. A complete nonempty chunk may
/// return successfully even if more chunks are expected.
pub fn visit<'a>(
    p: Profile,
    mut bytes: &'a [u8],
    cursor: &mut Checkpoint,
    final_input: bool,
    limit: usize,
    mut accept: impl FnMut(Decoded<'a>) -> Result<()>,
) -> Result<usize> {
    let next = reader(p)?;
    let mask = ip_mask(p);
    if limit != 0 && bytes.is_empty() && !final_input {
        return Err(Error::NeedMore(1));
    }
    let mut count = 0;
    while count < limit && !bytes.is_empty() {
        let (i, after) = decode_at(next, p, mask, bytes, *cursor, final_input, Decoded)?;
        accept(i)?;
        *cursor = after;
        bytes = &bytes[i.bytes.len()..];
        count += 1;
    }
    Ok(count)
}

/// Visit index entries with the same cursor and retry guarantees as [`visit`].
/// Compact readers skip derived work when the requested view permits it.
pub fn visit_summaries(
    p: Profile,
    bytes: &[u8],
    cursor: &mut Checkpoint,
    final_input: bool,
    limit: usize,
    mut accept: impl FnMut(Summary) -> Result<()>,
) -> Result<usize> {
    // Profiles invalid at construction still go through the ordinary
    // stream API, which preserves input and profile error precedence.
    #[cfg(feature = "x86")]
    if p.target == Target::X86
        && let Ok(d) = x86::CompactDecoder::new(p)
    {
        return compact::summaries(&d, bytes, cursor, final_input, limit, accept);
    }
    #[cfg(feature = "arm")]
    if p.target == Target::Arm
        && let Ok(d) = arm::CompactDecoder::new(p)
    {
        return compact::summaries(&d, bytes, cursor, final_input, limit, accept);
    }
    #[cfg(feature = "mips")]
    if p.target == Target::Mips
        && let Ok(d) = mips::CompactDecoder::new(p)
    {
        return compact::summaries(&d, bytes, cursor, final_input, limit, accept);
    }
    #[cfg(feature = "power")]
    if p.target == Target::Power
        && let Ok(d) = power::CompactDecoder::new(p)
    {
        return compact::summaries(&d, bytes, cursor, final_input, limit, accept);
    }
    #[cfg(feature = "cil")]
    if p.target == Target::Cil
        && let Ok(d) = cil::CompactDecoder::new(p)
    {
        return compact::summaries(&d, bytes, cursor, final_input, limit, accept);
    }
    #[cfg(feature = "evm")]
    if p.target == Target::Evm
        && let Ok(d) = evm::CompactDecoder::new(p)
    {
        return compact::summaries(&d, bytes, cursor, final_input, limit, accept);
    }
    #[cfg(feature = "lua")]
    if p.target == Target::Lua
        && let Ok(d) = lua::CompactDecoder::new(p)
    {
        return compact::summaries(&d, bytes, cursor, final_input, limit, accept);
    }
    #[cfg(feature = "cpython")]
    if p.target == Target::CPython
        && let Ok(d) = cpython::CompactDecoder::new(p)
    {
        return compact::summaries(&d, bytes, cursor, final_input, limit, accept);
    }
    #[cfg(feature = "wasm")]
    if p.target == Target::Wasm
        && let Ok(d) = wasm::CompactDecoder::new(p)
    {
        return compact::summaries(&d, bytes, cursor, final_input, limit, accept);
    }
    #[cfg(feature = "riscv")]
    if p.target == Target::Riscv
        && let Ok(d) = riscv::CompactDecoder::new(p)
    {
        return compact::summaries(&d, bytes, cursor, final_input, limit, accept);
    }
    visit(p, bytes, cursor, final_input, limit, |i| {
        accept(i.summary())
    })
}

/// Validate a byte position from the original base address, scanning only
/// the instructions that precede it. Keep the entire buffer available, since
/// bytes beyond a proposed boundary can change the preceding instruction.
/// A failed scan reports the start of the first unaccepted instruction.
/// For a position past the end, the failure checkpoint is the initial one.
pub fn checkpoint_at(
    profile: Profile,
    input: &[u8],
    base: u64,
    position: usize,
    final_input: bool,
) -> core::result::Result<Checkpoint, Fault> {
    let mut at = Checkpoint {
        position: 0,
        ip: base,
        state: State::default(),
    };
    let result = (|| {
        if position > input.len() {
            return Err(Error::Range);
        }
        match (profile.target, &mut at, final_input) {
            #[cfg(feature = "x86")]
            (Target::X86, cursor, last) => compact::seek(
                &x86::CompactDecoder::new(profile)?,
                input,
                cursor,
                position,
                last,
            ),
            #[cfg(feature = "arm")]
            (Target::Arm, cursor, last) => compact::seek(
                &arm::CompactDecoder::new(profile)?,
                input,
                cursor,
                position,
                last,
            ),
            #[cfg(feature = "mips")]
            (Target::Mips, cursor, last) => compact::seek(
                &mips::CompactDecoder::new(profile)?,
                input,
                cursor,
                position,
                last,
            ),
            #[cfg(feature = "power")]
            (Target::Power, cursor, last) => compact::seek(
                &power::CompactDecoder::new(profile)?,
                input,
                cursor,
                position,
                last,
            ),
            #[cfg(feature = "cil")]
            (Target::Cil, cursor, last) => compact::seek(
                &cil::CompactDecoder::new(profile)?,
                input,
                cursor,
                position,
                last,
            ),
            #[cfg(feature = "evm")]
            (Target::Evm, cursor, last) => compact::seek(
                &evm::CompactDecoder::new(profile)?,
                input,
                cursor,
                position,
                last,
            ),
            #[cfg(feature = "lua")]
            (Target::Lua, cursor, last) => compact::seek(
                &lua::CompactDecoder::new(profile)?,
                input,
                cursor,
                position,
                last,
            ),
            #[cfg(feature = "cpython")]
            (Target::CPython, cursor, last) => compact::seek(
                &cpython::CompactDecoder::new(profile)?,
                input,
                cursor,
                position,
                last,
            ),
            #[cfg(feature = "wasm")]
            (Target::Wasm, cursor, last) => compact::seek(
                &wasm::CompactDecoder::new(profile)?,
                input,
                cursor,
                position,
                last,
            ),
            #[cfg(feature = "riscv")]
            (Target::Riscv, cursor, last) => compact::seek(
                &riscv::CompactDecoder::new(profile)?,
                input,
                cursor,
                position,
                last,
            ),
            _ => {
                let next = reader(profile)?;
                let mask = ip_mask(profile);
                while at.position < position {
                    let bytes = &input[at.position..];
                    let (_, after) =
                        decode_at(next, profile, mask, bytes, at, final_input, |_, _| ())?;
                    if after.position > position {
                        return Err(Error::Alignment);
                    }
                    at = after;
                }
                Ok(())
            }
        }
    })();
    result.map(|()| at).map_err(|error| Fault { at, error })
}

/// A cursor over one input buffer that decodes complete instructions.
///
/// The backend is selected once, at construction. The buffer is treated as
/// final input. [`Decoder::try_decode`] leaves the cursor unchanged on failure,
/// while iteration yields one [`Fault`] and then stops.
#[derive(Clone)]
pub struct Decoder<'a> {
    input: &'a [u8],
    profile: Profile,
    next: Step,
    mask: u64,
    cursor: Checkpoint,
    base: u64,
    failed: bool,
}
impl<'a> Decoder<'a> {
    /// A decoder over `input` whose first byte is at address `ip`.
    ///
    /// # Errors
    ///
    /// Validates the profile as [`check_profile`] does: [`Error::Profile`] for
    /// an invalid mode or feature combination and [`Error::Unsupported`] for a
    /// target that is not enabled.
    pub fn with_ip(profile: Profile, input: &'a [u8], ip: u64) -> Result<Self> {
        let next = reader(profile)?;
        Ok(Self {
            input,
            profile,
            next,
            mask: ip_mask(profile),
            cursor: Checkpoint {
                position: 0,
                ip,
                state: State::default(),
            },
            base: ip,
            failed: false,
        })
    }
    /// A decoder over `input` starting at address zero. Errors as for
    /// [`Decoder::with_ip`].
    pub fn new(profile: Profile, input: &'a [u8]) -> Result<Self> {
        Self::with_ip(profile, input, 0)
    }
    /// Offset in bytes of the next instruction in the input.
    pub const fn position(&self) -> usize {
        self.cursor.position
    }
    /// Address of the next instruction.
    pub const fn ip(&self) -> u64 {
        self.cursor.ip
    }
    /// Position, address and state of the next instruction.
    pub const fn checkpoint(&self) -> Checkpoint {
        self.cursor
    }
    /// The input not yet decoded.
    pub fn remaining(&self) -> &'a [u8] {
        &self.input[self.position()..]
    }
    /// Scan from the beginning with [checkpoint_at] and commit only on success.
    pub fn seek(&mut self, position: usize) -> Result<()> {
        self.cursor = checkpoint_at(self.profile, self.input, self.base, position, true)
            .map_err(|fault| fault.error)?;
        self.failed = false;
        Ok(())
    }
    #[inline(always)]
    fn consume<T>(
        &mut self,
        accept: impl FnOnce(Instruction<'a>, Checkpoint) -> T,
    ) -> Result<Option<T>> {
        let bytes = self.remaining();
        if bytes.is_empty() {
            return Ok(None);
        }
        let (item, after) = decode_at(
            self.next,
            self.profile,
            self.mask,
            bytes,
            self.cursor,
            true,
            accept,
        )?;
        self.cursor = after;
        Ok(Some(item))
    }
    /// Decode the next instruction, or return `None` at the end of the input.
    /// On failure the cursor stays on the failed instruction.
    ///
    /// # Errors
    ///
    /// The decode errors of [`step`] with final input, and [`Error::Overflow`]
    /// if the position overflows.
    #[inline(always)]
    pub fn try_decode(&mut self) -> Result<Option<Decoded<'a>>> {
        self.consume(Decoded)
    }
    /// Retain the next instruction without allocating or borrowing the input.
    ///
    /// Returns [`Error::Unsupported`] without advancing the cursor if the next
    /// instruction exceeds 15 bytes.
    pub fn try_snapshot(&mut self) -> Result<Option<Snapshot>> {
        let bytes = self.remaining();
        if bytes.is_empty() {
            return Ok(None);
        }
        let (saved, after) = decode_at(
            self.next,
            self.profile,
            self.mask,
            bytes,
            self.cursor,
            true,
            |i, at| Snapshot::try_capture(i.profile, at, i.bytes),
        )?;
        let saved = saved?;
        self.cursor = after;
        Ok(Some(saved))
    }
    /// Decode the next instruction into `slot`. Returns `false`, leaving the
    /// slot unchanged, at the end of the input. Errors as for
    /// [`Decoder::try_decode`].
    pub fn decode_into(&mut self, slot: &mut Instruction<'a>) -> Result<bool> {
        Ok(self.consume(|i, _| *slot = i)?.is_some())
    }
    /// Decode instructions into `slots` until they are full or the input ends,
    /// and return the number written. Only that prefix of `slots` is written.
    ///
    /// # Errors
    ///
    /// Returns the number of instructions written before the failure and a
    /// [`Fault`] at the failed instruction, where the cursor stays.
    pub fn batch(
        &mut self,
        slots: &mut [Instruction<'a>],
    ) -> core::result::Result<usize, (usize, Fault)> {
        let mut count = 0;
        for slot in slots {
            match self.try_decode() {
                Ok(Some(i)) => {
                    *slot = i.edit();
                    count += 1;
                }
                Ok(None) => break,
                Err(error) => {
                    return Err((
                        count,
                        Fault {
                            at: self.cursor,
                            error,
                        },
                    ));
                }
            }
        }
        Ok(count)
    }
    /// Like [`Decoder::batch`], but fill `slots` with [`Summary`] entries
    /// through the compact reader where one exists.
    ///
    /// # Errors
    ///
    /// Returns the number of summaries written and a [`Fault`] at the failed
    /// instruction, where the cursor stays.
    pub fn summaries(
        &mut self,
        slots: &mut [Summary],
    ) -> core::result::Result<usize, (usize, Fault)> {
        let mut count = 0;
        visit_summaries(
            self.profile,
            self.remaining(),
            &mut self.cursor,
            true,
            slots.len(),
            |entry| {
                slots[count] = entry;
                count += 1;
                Ok(())
            },
        )
        .map_err(|error| {
            (
                count,
                Fault {
                    at: self.cursor,
                    error,
                },
            )
        })
    }
}
impl<'a> Iterator for Decoder<'a> {
    type Item = core::result::Result<Decoded<'a>, Fault>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.failed {
            return None;
        }
        match self.try_decode() {
            Ok(item) => item.map(Ok),
            Err(error) => {
                self.failed = true;
                Some(Err(Fault {
                    at: self.cursor,
                    error,
                }))
            }
        }
    }
}
/// Encode `i` at address `ip` into `out`, dispatching on its profile's target,
/// and return the number of bytes written.
///
/// The backend encodes from the edited fields, not from `i.bytes`, and
/// resolves relative operands against `ip`.
///
/// # Errors
///
/// Returns [`Error::Profile`] for an instruction that is not available on its
/// profile and [`Error::Unsupported`] for a target that is not enabled.
/// Otherwise the backend's errors are returned, including
/// [`Error::Capacity`] with the exact length when `out` is too short,
/// [`Error::Range`] for a displacement that does not fit,
/// [`Error::Alignment`] for a misaligned target and [`Error::Operand`] for
/// operands the form does not accept. Note that `varcha_power::encode` and
/// `varcha_power::encode_inst` return [`Error::Invalid`] directly on
/// structurally retained unavailable forms, while [`encode`] and
/// [`NativeRecord::encode`] check availability first and return
/// [`Error::Profile`].
#[cfg(feature = "encode")]
#[allow(unused_variables, unreachable_patterns)]
pub fn encode(i: &Instruction<'_>, ip: u64, out: &mut [u8]) -> Result<usize> {
    if !i.available {
        return Err(Error::Profile);
    }
    match i.profile.target {
        #[cfg(feature = "x86")]
        Target::X86 => x86::encode(i, ip, out),
        #[cfg(feature = "arm")]
        Target::Arm => arm::encode(i, ip, out),
        #[cfg(feature = "power")]
        Target::Power => power::encode(i, ip, out),
        #[cfg(feature = "mips")]
        Target::Mips => mips::encode(i, ip, out),
        #[cfg(feature = "evm")]
        Target::Evm => evm::encode(i, ip, out),
        #[cfg(feature = "lua")]
        Target::Lua => lua::encode(i, ip, out),
        #[cfg(feature = "wasm")]
        Target::Wasm => wasm::encode(i, ip, out),
        #[cfg(feature = "cil")]
        Target::Cil => cil::encode(i, ip, out),
        #[cfg(feature = "cpython")]
        Target::CPython => cpython::encode(i, ip, out),
        #[cfg(feature = "riscv")]
        Target::Riscv => riscv::encode(i, ip, out),
        _ => Err(Error::Unsupported),
    }
}

/// Write `i` in the `syntax` dialect with default options. Equivalent to
/// [`render`] through [`printing::Printer::plain`].
///
/// # Errors
///
/// Returns [`core::fmt::Error`] when the writer fails, the profile has
/// unknown extension bits, the target is not enabled or the backend cannot
/// format the instruction.
#[cfg(feature = "format")]
#[allow(unused_variables, unreachable_patterns)]
pub fn format(
    i: &Instruction<'_>,
    syntax: Syntax,
    out: &mut dyn core::fmt::Write,
) -> core::fmt::Result {
    render(i, &mut printing::Printer::plain(out, syntax))
}

/// Render through the same family rules as `format`, with optional semantic
/// spans, inline address resolution and formatting controls.
#[cfg(feature = "format")]
#[allow(unused_variables, unreachable_patterns)]
pub fn render(i: &Instruction<'_>, out: &mut printing::Printer<'_, '_>) -> core::fmt::Result {
    check_extensions(i.profile).map_err(|_| core::fmt::Error)?;
    match i.profile.target {
        #[cfg(feature = "x86")]
        Target::X86 => x86::render(i, out),
        #[cfg(feature = "arm")]
        Target::Arm => arm::render(i, out),
        #[cfg(feature = "power")]
        Target::Power => power::render(i, out),
        #[cfg(feature = "mips")]
        Target::Mips => mips::render(i, out),
        #[cfg(feature = "evm")]
        Target::Evm => evm::render(i, out),
        #[cfg(feature = "lua")]
        Target::Lua => lua::render(i, out),
        #[cfg(feature = "wasm")]
        Target::Wasm => wasm::render(i, out),
        #[cfg(feature = "cil")]
        Target::Cil => cil::render(i, out),
        #[cfg(feature = "cpython")]
        Target::CPython => cpython::render(i, out),
        #[cfg(feature = "riscv")]
        Target::Riscv => riscv::render(i, out),
        _ => Err(core::fmt::Error),
    }
}
/// Format `i` into `out` and return the text.
///
/// # Errors
///
/// Returns [`Error::Profile`] for unknown extension bits, [`Error::Capacity`]
/// with the required length when `out` is too short, and
/// [`Error::Unsupported`] when the instruction cannot be formatted.
#[cfg(feature = "format")]
pub fn format_into<'b>(i: &Instruction<'_>, syntax: Syntax, out: &'b mut [u8]) -> Result<&'b str> {
    check_extensions(i.profile)?;
    let mut sink = Buffer::new(out);
    format(i, syntax, &mut sink).map_err(|_| Error::Unsupported)?;
    sink.finish()
}
/// Format `i` into a new `String`.
///
/// # Errors
///
/// Returns [`Error::Profile`] for unknown extension bits and
/// [`Error::Unsupported`] when the instruction cannot be formatted.
#[cfg(all(feature = "alloc", feature = "format"))]
pub fn format_owned(i: &Instruction<'_>, syntax: Syntax) -> Result<alloc::string::String> {
    check_extensions(i.profile)?;
    let mut out = alloc::string::String::new();
    format(i, syntax, &mut out).map_err(|_| Error::Unsupported)?;
    Ok(out)
}
