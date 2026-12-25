#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]
//! Legacy EVM bytecode. A short PUSH has a physical span and a distinct VM PC increment.
#[cfg(feature = "format")]
use varcha_core::Syntax;
use varcha_core::{Error, Flow, Instruction, Operand, Profile, Result, State, Target};

pub mod analyze;
mod compact;
pub mod eof;
mod inst;
#[cfg(feature = "asm")]
use compact::record;
pub use compact::{CompactDecoder, CompactInstruction};
#[cfg(feature = "encode")]
pub use inst::encode_inst;
#[cfg(feature = "format")]
pub use inst::format_inst;
pub use inst::{Inst, effects_inst};

/// EVM option bits in [`varcha_core::Profile::options`].
///
/// Legacy EVM profiles accept no option bits.
pub mod opt {
    /// The `Profile::options` bits of [`crate::DEFAULT`]: none.
    pub const DEFAULT: u64 = 0;

    /// Every accepted EVM bit of `Profile::options`: none.
    pub const MASK: u64 = 0;
}

/// Named legacy EVM protocol forks ordered by activation epoch.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
#[repr(u32)]
pub enum Fork {
    /// Frontier (mode 0).
    Frontier,
    /// Homestead (mode 1).
    Homestead,
    /// Byzantium (mode 2).
    Byzantium,
    /// Constantinople (mode 3).
    Constantinople,
    /// Istanbul (mode 4).
    Istanbul,
    /// London (mode 5).
    London,
    /// Paris / The Merge (mode 6; renames `0x44` to `PREVRANDAO`).
    Paris,
    /// Shanghai (mode 7; introduces `PUSH0`).
    Shanghai,
    /// Cancun (mode 8; introduces `BLOBHASH`, `BLOBBASEFEE`, `TLOAD`, `TSTORE`, `MCOPY`).
    Cancun,
    /// Prague (mode 9; same legacy opcode set as Cancun).
    Prague,
    /// Osaka (mode 10; introduces `CLZ`).
    Osaka,
}
use Fork::*;
/// All eleven supported legacy EVM forks in mode order (`0..=10`).
pub const FORKS: [Fork; 11] = [
    Frontier,
    Homestead,
    Byzantium,
    Constantinople,
    Istanbul,
    London,
    Paris,
    Shanghai,
    Cancun,
    Prague,
    Osaka,
];
impl Fork {
    /// Return the [`Profile`] selecting this EVM fork with no options or extensions.
    pub const fn profile(self) -> Profile {
        Profile::new(Target::Evm, self as u32)
    }
}
/// Default legacy EVM profile ([`Fork::Osaka`], mode `10`, no options).
pub const DEFAULT: Profile = Osaka.profile();

/// Validate an EVM profile independently of any input bytes.
///
/// Returns [`Error::Unsupported`] for another target and [`Error::Profile`]
/// for an unknown fork mode or nonzero option or extension words.
pub fn check_profile(profile: Profile) -> Result<()> {
    if profile.target != Target::Evm {
        return Err(Error::Unsupported);
    }
    fork(profile).map(|_| ())
}

/// Extract the validated [`Fork`] from an EVM profile, returning
/// [`Error::Unsupported`] for another target and [`Error::Profile`] otherwise.
pub fn fork(p: Profile) -> Result<Fork> {
    if p.target != Target::Evm {
        return Err(Error::Unsupported);
    }
    if p.extensions != 0 || p.extensions_1 != 0 || p.extensions_2 != 0 || p.options != 0 {
        return Err(Error::Profile);
    }
    FORKS.get(p.mode as usize).copied().ok_or(Error::Profile)
}

const PUSH: [&str; 32] = [
    "PUSH1", "PUSH2", "PUSH3", "PUSH4", "PUSH5", "PUSH6", "PUSH7", "PUSH8", "PUSH9", "PUSH10",
    "PUSH11", "PUSH12", "PUSH13", "PUSH14", "PUSH15", "PUSH16", "PUSH17", "PUSH18", "PUSH19",
    "PUSH20", "PUSH21", "PUSH22", "PUSH23", "PUSH24", "PUSH25", "PUSH26", "PUSH27", "PUSH28",
    "PUSH29", "PUSH30", "PUSH31", "PUSH32",
];
const DUP: [&str; 16] = [
    "DUP1", "DUP2", "DUP3", "DUP4", "DUP5", "DUP6", "DUP7", "DUP8", "DUP9", "DUP10", "DUP11",
    "DUP12", "DUP13", "DUP14", "DUP15", "DUP16",
];
const SWAP: [&str; 16] = [
    "SWAP1", "SWAP2", "SWAP3", "SWAP4", "SWAP5", "SWAP6", "SWAP7", "SWAP8", "SWAP9", "SWAP10",
    "SWAP11", "SWAP12", "SWAP13", "SWAP14", "SWAP15", "SWAP16",
];
const LOG: [&str; 5] = ["LOG0", "LOG1", "LOG2", "LOG3", "LOG4"];

/// Identity and stack behavior before any attempt to resolve dynamic control flow.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Opcode {
    /// Canonical uppercase mnemonic for the active fork (e.g., `PREVRANDAO` from Paris onward).
    pub name: &'static str,
    /// First fork in which this byte is assigned and available.
    pub introduced: Fork,
    /// Stack items consumed beyond preserved slots (`DUP`/`SWAP` report `0`).
    pub pop: u8,
    /// Stack items produced.
    pub push: u8,
    /// Minimum stack height required before execution (`1..=16` for `DUP`, `2..=17` for `SWAP`).
    pub depth: u8,
    /// Structural control-flow class when available.
    pub flow: Flow,
}

/// Unknown byte values have no descriptor. 0xfe is the explicit INVALID trap.
pub const fn opcode(byte: u8, version: Fork) -> Option<Opcode> {
    let (name, since, pop, push) = match byte {
        0x00 => ("STOP", Frontier, 0, 0),
        0x01 => ("ADD", Frontier, 2, 1),
        0x02 => ("MUL", Frontier, 2, 1),
        0x03 => ("SUB", Frontier, 2, 1),
        0x04 => ("DIV", Frontier, 2, 1),
        0x05 => ("SDIV", Frontier, 2, 1),
        0x06 => ("MOD", Frontier, 2, 1),
        0x07 => ("SMOD", Frontier, 2, 1),
        0x08 => ("ADDMOD", Frontier, 3, 1),
        0x09 => ("MULMOD", Frontier, 3, 1),
        0x0a => ("EXP", Frontier, 2, 1),
        0x0b => ("SIGNEXTEND", Frontier, 2, 1),
        0x10 => ("LT", Frontier, 2, 1),
        0x11 => ("GT", Frontier, 2, 1),
        0x12 => ("SLT", Frontier, 2, 1),
        0x13 => ("SGT", Frontier, 2, 1),
        0x14 => ("EQ", Frontier, 2, 1),
        0x15 => ("ISZERO", Frontier, 1, 1),
        0x16 => ("AND", Frontier, 2, 1),
        0x17 => ("OR", Frontier, 2, 1),
        0x18 => ("XOR", Frontier, 2, 1),
        0x19 => ("NOT", Frontier, 1, 1),
        0x1a => ("BYTE", Frontier, 2, 1),
        0x1b => ("SHL", Constantinople, 2, 1),
        0x1c => ("SHR", Constantinople, 2, 1),
        0x1d => ("SAR", Constantinople, 2, 1),
        0x1e => ("CLZ", Osaka, 1, 1),
        0x20 => ("KECCAK256", Frontier, 2, 1),
        0x30 => ("ADDRESS", Frontier, 0, 1),
        0x31 => ("BALANCE", Frontier, 1, 1),
        0x32 => ("ORIGIN", Frontier, 0, 1),
        0x33 => ("CALLER", Frontier, 0, 1),
        0x34 => ("CALLVALUE", Frontier, 0, 1),
        0x35 => ("CALLDATALOAD", Frontier, 1, 1),
        0x36 => ("CALLDATASIZE", Frontier, 0, 1),
        0x37 => ("CALLDATACOPY", Frontier, 3, 0),
        0x38 => ("CODESIZE", Frontier, 0, 1),
        0x39 => ("CODECOPY", Frontier, 3, 0),
        0x3a => ("GASPRICE", Frontier, 0, 1),
        0x3b => ("EXTCODESIZE", Frontier, 1, 1),
        0x3c => ("EXTCODECOPY", Frontier, 4, 0),
        0x3d => ("RETURNDATASIZE", Byzantium, 0, 1),
        0x3e => ("RETURNDATACOPY", Byzantium, 3, 0),
        0x3f => ("EXTCODEHASH", Constantinople, 1, 1),
        0x40 => ("BLOCKHASH", Frontier, 1, 1),
        0x41 => ("COINBASE", Frontier, 0, 1),
        0x42 => ("TIMESTAMP", Frontier, 0, 1),
        0x43 => ("NUMBER", Frontier, 0, 1),
        0x44 => (
            if version as u32 >= Paris as u32 {
                "PREVRANDAO"
            } else {
                "DIFFICULTY"
            },
            Frontier,
            0,
            1,
        ),
        0x45 => ("GASLIMIT", Frontier, 0, 1),
        0x46 => ("CHAINID", Istanbul, 0, 1),
        0x47 => ("SELFBALANCE", Istanbul, 0, 1),
        0x48 => ("BASEFEE", London, 0, 1),
        0x49 => ("BLOBHASH", Cancun, 1, 1),
        0x4a => ("BLOBBASEFEE", Cancun, 0, 1),
        0x50 => ("POP", Frontier, 1, 0),
        0x51 => ("MLOAD", Frontier, 1, 1),
        0x52 => ("MSTORE", Frontier, 2, 0),
        0x53 => ("MSTORE8", Frontier, 2, 0),
        0x54 => ("SLOAD", Frontier, 1, 1),
        0x55 => ("SSTORE", Frontier, 2, 0),
        0x56 => ("JUMP", Frontier, 1, 0),
        0x57 => ("JUMPI", Frontier, 2, 0),
        0x58 => ("PC", Frontier, 0, 1),
        0x59 => ("MSIZE", Frontier, 0, 1),
        0x5a => ("GAS", Frontier, 0, 1),
        0x5b => ("JUMPDEST", Frontier, 0, 0),
        0x5c => ("TLOAD", Cancun, 1, 1),
        0x5d => ("TSTORE", Cancun, 2, 0),
        0x5e => ("MCOPY", Cancun, 3, 0),
        0x5f => ("PUSH0", Shanghai, 0, 1),
        0x60..=0x7f => (PUSH[(byte - 0x60) as usize], Frontier, 0, 1),
        0x80..=0x8f => (DUP[(byte - 0x80) as usize], Frontier, 0, 1),
        0x90..=0x9f => (SWAP[(byte - 0x90) as usize], Frontier, 0, 0),
        0xa0..=0xa4 => (LOG[(byte - 0xa0) as usize], Frontier, byte - 0xa0 + 2, 0),
        0xf0 => ("CREATE", Frontier, 3, 1),
        0xf1 => ("CALL", Frontier, 7, 1),
        0xf2 => ("CALLCODE", Frontier, 7, 1),
        0xf3 => ("RETURN", Frontier, 2, 0),
        0xf4 => ("DELEGATECALL", Homestead, 6, 1),
        0xf5 => ("CREATE2", Constantinople, 4, 1),
        0xfa => ("STATICCALL", Byzantium, 6, 1),
        0xfd => ("REVERT", Byzantium, 2, 0),
        0xfe => ("INVALID", Frontier, 0, 0),
        0xff => ("SELFDESTRUCT", Frontier, 1, 0),
        _ => return None,
    };
    let depth = match byte {
        0x80..=0x8f => byte - 0x80 + 1,
        0x90..=0x9f => byte - 0x90 + 2,
        _ => pop,
    };
    let flow = match byte {
        0 | 0xff => Flow::Stop,
        0x56 => Flow::Indirect,
        0x57 => Flow::Conditional,
        0xf0..=0xf2 | 0xf4 | 0xf5 | 0xfa => Flow::Call,
        0xf3 | 0xfd => Flow::Return,
        0xfe => Flow::Trap,
        _ => Flow::Next,
    };
    Some(Opcode {
        name,
        introduced: since,
        pop,
        push,
        depth,
        flow,
    })
}

/// Return the immediate payload width in bytes for `PUSH0` (`0`) through `PUSH32` (`32`).
pub const fn push_width(code: u32) -> Option<usize> {
    if code >= 0x5f && code <= 0x7f {
        Some((code - 0x5f) as usize)
    } else {
        None
    }
}

/// Decode one legacy EVM instruction from `bytes` at address `ip`.
///
/// When `final_input` is `false`, a short `PUSH` returns [`Error::NeedMore`].
/// When `true`, it borrows the available bytes and sets `advance` to the full
/// logical VM PC increment.
#[inline]
pub fn decode(
    profile: Profile,
    bytes: &[u8],
    ip: u64,
    state: State,
    final_input: bool,
) -> Result<(Instruction<'_>, State)> {
    Ok((compact::decode(profile, bytes, ip, final_input)?, state))
}

/// True iff this code position is a JUMPDEST outside PUSH payloads.
pub fn is_jumpdest(bytes: &[u8], offset: usize) -> bool {
    if bytes.get(offset) != Some(&0x5b) {
        return false;
    }
    let mut cursor = 0;
    while cursor < offset {
        cursor += 1 + push_width(bytes[cursor] as u32).unwrap_or(0);
    }
    cursor == offset
}

/// A direct dependency of the effective opcode on this code object.
/// This classification does not try to derive values from the stack.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Dependency {
    /// Unconditional dynamic `JUMP` (`0x56`).
    Jump = 1,
    /// Conditional dynamic `JUMPI` (`0x57`).
    JumpIf,
    /// Program-counter observation (`PC`, `0x58`).
    Pc,
    /// Code-length observation (`CODESIZE`, `0x38`).
    CodeSize,
    /// Code-byte observation (`CODECOPY`, `0x39`).
    CodeCopy,
    /// An explicitly marked PUSH supplying the next jump's destination.
    JumpAddress,
    /// At the original end of input a missing suffix supplied zero bytes.
    ShortPush,
}

/// Classify position-dependent operations, declared references and final
/// short pushes. A dynamic jump still needs a matching declaration in layout.
pub fn dependency(i: &Instruction<'_>) -> Result<Option<Dependency>> {
    fork(i.profile)?;
    Ok(match i.code {
        0x38 => Some(Dependency::CodeSize),
        0x39 => Some(Dependency::CodeCopy),
        0x56 => Some(Dependency::Jump),
        0x57 => Some(Dependency::JumpIf),
        0x58 => Some(Dependency::Pc),
        0x5f..=0x7f if i.modifiers & JUMP_TARGET != 0 => Some(Dependency::JumpAddress),
        0x60..=0x7f
            if i.bytes.first().copied() == Some(i.code as u8)
                && i.bytes.len() <= (i.code - 0x5f) as usize =>
        {
            Some(Dependency::ShortPush)
        }
        _ => None,
    })
}

/// Reject implicit movement when control or code layout is observable.
pub fn check_move(i: &Instruction<'_>) -> Result<()> {
    match dependency(i)? {
        None | Some(Dependency::ShortPush) => Ok(()),
        _ => Err(Error::Context),
    }
}

/// A constructed address PUSH whose payload width follows the bound target.
/// The decoded byte stream never sets this bit.
pub const AUTO_WIDTH: u64 = 1;
/// This PUSH supplies the address consumed by an adjacent JUMP or JUMPI.
/// Layout verifies that pair and checks an in-image JUMPDEST. Ordinary
/// address labels and decoded payloads never acquire this bit implicitly.
pub const JUMP_TARGET: u64 = 2;

fn address_width(version: Fork, target: u64) -> usize {
    let bytes = (64 - target.leading_zeros()).div_ceil(8) as usize;
    bytes.max(usize::from(version < Shanghai))
}

/// Determine the concrete PUSH width without interpreting integer data as a label.
pub fn resolved_width(i: &Instruction<'_>) -> Result<usize> {
    let version = fork(i.profile)?;
    let width = push_width(i.code).ok_or(Error::Operand)?;
    let control = i.modifiers & JUMP_TARGET != 0;
    if control {
        if !matches!(i.operands[0], Operand::Target(_)) {
            return Err(Error::Operand);
        }
        if let Some(&head) = i.bytes.first() {
            let original = push_width(u32::from(head)).ok_or(Error::Context)?;
            if original + 1 != i.bytes.len() || original == 0 && version < Shanghai {
                return Err(Error::Context);
            }
        }
    }
    match (i.modifiers & !JUMP_TARGET, i.operands[0]) {
        (0, _) => Ok(width),
        (AUTO_WIDTH, Operand::Target(t)) if control || i.bytes.is_empty() => {
            Ok(address_width(version, t))
        }
        _ => Err(Error::Operand),
    }
}

/// The semantic stack value as 32 big-endian bytes. A short final PUSH is padded on the right.
pub fn push_value(i: &Instruction<'_>) -> Result<[u8; 32]> {
    let version = fork(i.profile)?;
    let width = resolved_width(i)?;
    if width == 0 && version < Shanghai {
        return Err(Error::Unsupported);
    }
    if i.operands[1..].iter().any(|o| *o != Operand::None) {
        return Err(Error::Operand);
    }
    let mut result = [0; 32];
    match i.operands[0] {
        Operand::None if width == 0 => {}
        Operand::Target(0) if width == 0 && i.modifiers != 0 => {}
        Operand::Target(_) if width == 0 && i.modifiers == JUMP_TARGET => return Err(Error::Range),
        Operand::Bytes(raw) if width > 0 && raw.len() <= width => {
            result[32 - width..][..raw.len()].copy_from_slice(raw)
        }
        Operand::Imm(v) | Operand::Target(v) if width > 0 => {
            if width < 8 && v >> (width * 8) != 0 {
                return Err(Error::Range);
            }
            result[24..].copy_from_slice(&v.to_be_bytes());
        }
        _ => return Err(Error::Operand),
    }
    Ok(result)
}

/// Encode `i` into `out` and return the number of bytes written.
#[cfg(feature = "encode")]
pub fn encode(i: &Instruction<'_>, _ip: u64, out: &mut [u8]) -> Result<usize> {
    let version = fork(i.profile)?;
    if !i.available {
        return Err(Error::Profile);
    }
    if i.modifiers & AUTO_WIDTH != 0 {
        let width = resolved_width(i)?;
        let value = push_value(i)?;
        let mut bytes = [0; 9];
        bytes[0] = 0x5f + width as u8;
        bytes[1..1 + width].copy_from_slice(&value[32 - width..]);
        return varcha_core::emit(out, &bytes[..1 + width]);
    }
    if i.modifiers != 0 && i.modifiers != JUMP_TARGET {
        return Err(Error::Operand);
    }
    if i.modifiers == JUMP_TARGET && push_width(i.code).is_none() {
        return Err(Error::Operand);
    }
    let byte = u8::try_from(i.code).map_err(|_| Error::Invalid)?;
    let info = opcode(byte, version).ok_or(Error::Invalid)?;
    if version < info.introduced {
        return Err(Error::Profile);
    }
    let mut tmp = [0; 33];
    tmp[0] = byte;
    let width = push_width(i.code).unwrap_or(0);
    if width > 0 || i.modifiers == JUMP_TARGET {
        tmp[1..1 + width].copy_from_slice(&push_value(i)?[32 - width..]);
    } else if i.operands.iter().any(|o| *o != Operand::None) {
        return Err(Error::Operand);
    }
    varcha_core::emit(out, &tmp[..1 + width])
}

/// Validate `i` against its effective fork profile, opcode, modifiers, and
/// operands, refresh derived fields, and detach `bytes`.
///
/// Returns [`Error::Profile`] when `i.available` is `false` or the profile is
/// invalid, [`Error::Invalid`] when `i.opcode_offset` is nonzero or the byte
/// is unassigned, and [`Error::Unsupported`] for fork-disabled opcodes.
#[cfg(feature = "encode")]
pub fn exact<'a>(i: &Instruction<'a>) -> Result<Instruction<'a>> {
    if !i.available {
        return Err(Error::Profile);
    }
    if i.opcode_offset != 0 {
        return Err(Error::Invalid);
    }
    let mut buf = [0u8; 33];
    let len = encode(i, i.ip, &mut buf)?;
    let mut canonical = compact::record_any(i.profile, i.ip, &[], buf[0])?;
    canonical.operands = i.operands;
    canonical.modifiers = i.modifiers;
    canonical.bytes = &[];
    canonical.advance = len as u64;
    Ok(canonical)
}

/// Construct an operand-free EVM instruction for `version` and `byte`.
#[cfg(feature = "asm")]
pub fn simple(version: Fork, byte: u8) -> Result<Instruction<'static>> {
    if (0x60..=0x7f).contains(&byte) {
        return Err(Error::Operand);
    }
    let i = record(version.profile(), 0, &[], byte)?;
    if !i.available {
        return Err(Error::Unsupported);
    }
    Ok(i)
}

/// Select an active EVM instruction by case-insensitive mnemonic and operands.
///
/// Accepts every active opcode on `profile` (respecting `DIFFICULTY` before
/// Paris, `PREVRANDAO` from Paris onward, `PUSH0` from Shanghai onward, and
/// `CLZ` in Osaka). Also accepts the `"PUSH"` alias to select the shortest
/// legal width for [`Operand::Bytes`], [`Operand::Imm`], or
/// [`Operand::Target`] (setting [`AUTO_WIDTH`] for targets).
///
/// Returns [`Error::Profile`] for invalid profiles, [`Error::Invalid`] for
/// unknown mnemonics, [`Error::Unsupported`] for mnemonics unavailable on the
/// selected fork, [`Error::Operand`] for mismatched operand kinds or arity,
/// and [`Error::Range`] when a value exceeds the requested `PUSH` width.
#[cfg(feature = "asm")]
pub fn select<'a>(
    profile: Profile,
    ip: u64,
    mnemonic: &str,
    operands: &[Operand<'a>],
) -> Result<Instruction<'a>> {
    let version = fork(profile)?;
    if mnemonic.eq_ignore_ascii_case("PUSH") {
        let [arg] = operands else {
            return Err(Error::Operand);
        };
        let mut i = match *arg {
            Operand::Bytes(raw) => push_minimal(version, raw)?,
            Operand::Imm(v) => push_u64(version, v),
            Operand::Target(t) => push_address(version, t),
            _ => return Err(Error::Operand),
        };
        i.ip = ip;
        return Ok(i);
    }
    let mut matched = None;
    for byte in 0u8..=255 {
        if let Some(op) = opcode(byte, version)
            && op.name.eq_ignore_ascii_case(mnemonic)
        {
            matched = Some((byte, op));
            break;
        }
    }
    let Some((byte, op)) = matched else {
        return Err(Error::Invalid);
    };
    if version < op.introduced {
        return Err(Error::Unsupported);
    }
    if let Some(width @ 1..=32) = push_width(u32::from(byte)) {
        let [arg] = operands else {
            return Err(Error::Operand);
        };
        let mut i = match *arg {
            Operand::Bytes(raw) => {
                if raw.len() > width {
                    return Err(Error::Range);
                }
                let mut r = record(profile, ip, &[], byte)?;
                r.operands[0] = Operand::Bytes(raw);
                r
            }
            Operand::Imm(v) => {
                let mut r = record(profile, ip, &[], byte)?;
                r.operands[0] = Operand::Imm(v);
                r
            }
            Operand::Target(t) => {
                let mut r = push_target(version, width as u8, t)?;
                r.ip = ip;
                r
            }
            _ => return Err(Error::Operand),
        };
        i.ip = ip;
        return checked(&i);
    }
    if !operands.is_empty() {
        return Err(Error::Operand);
    }
    let mut i = simple(version, byte)?;
    i.ip = ip;
    Ok(i)
}

/// Check a constructed or edited EVM instruction and refresh its derived fields.
/// The returned form is detached from the original location and borrows only
/// the payload, if present. An automatic address remains relocatable.
#[cfg(feature = "asm")]
pub fn checked<'a>(i: &Instruction<'a>) -> Result<Instruction<'a>> {
    let mut bytes = [0; 33];
    encode(i, i.ip, &mut bytes)?;
    let mut canonical = record(i.profile, i.ip, &[], bytes[0])?;
    canonical.operands = i.operands;
    canonical.modifiers = i.modifiers;
    Ok(canonical)
}

/// Explicit PUSH width. Empty input chooses PUSH0 if the fork supports it.
#[cfg(feature = "asm")]
pub fn push(version: Fork, value: &[u8]) -> Result<Instruction<'_>> {
    if value.len() > 32 {
        return Err(Error::Range);
    }
    if value.is_empty() {
        return simple(version, 0x5f);
    }
    let mut i = record(version.profile(), 0, &[], 0x5f + value.len() as u8)?;
    i.operands[0] = Operand::Bytes(value);
    Ok(i)
}
/// Smallest legal unsigned integer PUSH for this fork.
#[cfg(feature = "asm")]
pub fn push_u64(version: Fork, value: u64) -> Instruction<'static> {
    if value == 0 && version >= Shanghai {
        return simple(version, 0x5f).unwrap();
    }
    let width = address_width(version, value);
    let mut i = record(version.profile(), 0, &[], 0x5f + width as u8).unwrap();
    i.operands[0] = Operand::Imm(value);
    i
}

/// Smallest legal PUSH for an explicitly identified address. During layout
/// the width is recomputed whenever the label address changes.
#[cfg(feature = "asm")]
pub fn push_address(version: Fork, target: u64) -> Instruction<'static> {
    let mut i = push_u64(version, target);
    i.operands[0] = Operand::Target(target);
    i.modifiers = AUTO_WIDTH;
    i
}

/// Construct the PUSH of a checked adjacent PUSH/JUMP or PUSH/JUMPI pair.
/// Width zero selects automatic sizing. 1..=32 request an exact payload.
/// Bind operand zero with a Reference, or pass an absolute output address.
/// The layout must include the destination as an actual JUMPDEST instruction.
#[cfg(feature = "asm")]
pub fn jump_address(version: Fork, target: u64, width: u8) -> Result<Instruction<'static>> {
    let mut i = if width == 0 {
        push_address(version, target)
    } else {
        push_target(version, width, target)?
    };
    i.modifiers |= JUMP_TARGET;
    Ok(i)
}

/// Explicitly declare the target of an existing complete PUSH. The original
/// span is retained for relocation. Automatic sizing is opt-in. The old
/// address must fit u64 and identify a relocated instruction start unless
/// an explicit label overrides it. No matching is inferred from raw bytes.
#[cfg(feature = "encode")]
pub fn declare_jump<'a>(i: &Instruction<'a>, automatic: bool) -> Result<Instruction<'a>> {
    if i.bytes.is_empty() {
        return Err(Error::Context);
    }
    let (mut original, _) = decode(i.profile, i.bytes, i.ip, State::default(), true)?;
    if !original.available || push_width(original.code).is_none() {
        return Err(Error::Operand);
    }
    if original.bytes.len() != i.bytes.len()
        || original.advance != i.bytes.len() as u64
        || original.code != i.code
        || original.operands != i.operands
        || i.modifiers != 0
        || i.opcode_offset != 0
        || !i.available
        || i.advance != original.advance
    {
        return Err(Error::Context);
    }
    let value = push_value(&original)?;
    if value[..24].iter().any(|b| *b != 0) {
        return Err(Error::Range);
    }
    let mut low = [0; 8];
    low.copy_from_slice(&value[24..]);
    original.operands[0] = Operand::Target(u64::from_be_bytes(low));
    original.modifiers = JUMP_TARGET | if automatic { AUTO_WIDTH } else { 0 };
    Ok(original)
}

/// Choose the shortest legal PUSH for a big-endian 256-bit unsigned value.
/// Input leading zeros are discarded. Use `push` for exact-width payloads.
#[cfg(feature = "asm")]
pub fn push_minimal(version: Fork, value: &[u8]) -> Result<Instruction<'_>> {
    if value.len() > 32 {
        return Err(Error::Range);
    }
    let Some(pos) = value.iter().position(|&b| b != 0) else {
        return Ok(push_u64(version, 0));
    };
    push(version, &value[pos..])
}

/// Construct a stack duplicate, numbered from one at the top.
#[cfg(feature = "asm")]
pub fn dup(version: Fork, depth: u8) -> Result<Instruction<'static>> {
    if !(1..=16).contains(&depth) {
        return Err(Error::Operand);
    }
    simple(version, 0x7f + depth)
}

/// Swap the top with the item `distance` slots below it (one through sixteen).
#[cfg(feature = "asm")]
pub fn swap(version: Fork, distance: u8) -> Result<Instruction<'static>> {
    if !(1..=16).contains(&distance) {
        return Err(Error::Operand);
    }
    simple(version, 0x8f + distance)
}

/// A fixed-width PUSH with an explicit address operand for a label or target.
#[cfg(feature = "asm")]
pub fn push_target(version: Fork, width: u8, target: u64) -> Result<Instruction<'static>> {
    if !(1..=32).contains(&width) {
        return Err(Error::Range);
    }
    let mut i = record(version.profile(), 0, &[], 0x5f + width)?;
    i.operands[0] = Operand::Target(target);
    push_value(&i)?;
    Ok(i)
}

/// Format `i` as plain text using `syntax`.
#[cfg(feature = "format")]
pub fn format(
    i: &Instruction<'_>,
    syntax: Syntax,
    out: &mut dyn core::fmt::Write,
) -> core::fmt::Result {
    render(i, &mut varcha_core::printing::Printer::plain(out, syntax))
}

/// Render `i` into a structured [`varcha_core::printing::Printer`].
#[cfg(feature = "format")]
pub fn render(
    i: &Instruction<'_>,
    out: &mut varcha_core::printing::Printer<'_, '_>,
) -> core::fmt::Result {
    use core::fmt::Write;
    out.begin(i.profile.target);
    use varcha_core::printing::{ReferenceKind, Role};
    let width = if push_width(i.code).is_some() {
        Some(resolved_width(i).map_err(|_| core::fmt::Error)?)
    } else {
        None
    };
    let name = match width {
        Some(0) => "PUSH0",
        Some(n) => PUSH[n - 1],
        None => i.mnemonic,
    };
    out.tag(Role::Mnemonic, name)?;
    if i.mnemonic == "INVALID" && i.code != 0xfe {
        out.write_char(' ')?;
        out.tag(Role::Bytes, format_args!("0x{:02x}", i.code))?;
    }
    if let Some(width @ 1..) = width {
        let v = push_value(i).map_err(|_| core::fmt::Error)?;
        out.write_char(' ')?;
        out.operand(0);
        if let Operand::Target(t) = i.operands[0]
            && let Some(symbol) = out.resolve(ReferenceKind::Target, t, None)
        {
            return out.symbol(symbol);
        }
        out.group(Role::Bytes, |out| {
            out.write_str("0x")?;
            for b in &v[32 - width..] {
                write!(out, "{b:02x}")?;
            }
            Ok(())
        })?;
    }
    Ok(())
}
