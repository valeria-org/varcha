//! Profile-specific instruction discovery. An ID is the opcode bytes in
//! reading order. Never reinterpret an F0 identity under a different profile.
use super::*;

/// Expected operand role for exact mnemonic construction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Argument {
    /// No operand.
    None,
    /// Signed integer constant (`Operand::Signed`).
    Signed,
    /// IEEE-754 floating-point bit pattern (`Operand::Imm`).
    FloatBits,
    /// Argument or local variable slot (`Operand::Index`).
    Variable,
    /// Absolute branch target (`Operand::Target`).
    Target,
    /// Zero or more absolute `switch` arm targets (`Operand::Target`).
    Switch,
    /// Tagged ECMA-335 metadata token (`Operand::Index`).
    Token,
    /// `unaligned.` alignment value (`Operand::Imm`: 1, 2, or 4).
    Alignment,
    /// `no.` check-omission mask (`Operand::Imm`: 1..=7).
    Checks,
    /// One-byte Mono conversion identifier (`Operand::Imm`).
    Conversion,
    /// Four-byte opaque Mono runtime index (`Operand::Index`).
    RuntimeIndex,
}

/// Profile-specific descriptor for one assigned opcode identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Operator {
    /// Opcode bytes in reading order (e.g., `0xfe01` for `ceq`).
    pub code: u32,
    /// Exact mnemonic spelling in the queried profile.
    pub mnemonic: &'static str,
    /// Required operand shape for exact construction.
    pub argument: Argument,
    /// Fixed bytes after the opcode. For switch this is just the count.
    pub width: u8,
    /// The expected metadata use, if any. Mono indices are runtime-private.
    pub token: Option<TokenKind>,
    /// A prefix can be emitted alone only in RAW_PREFIXES mode.
    pub prefix: bool,
    /// Whether this operator can be decoded or constructed standalone in this profile.
    pub standalone: bool,
}

fn describe(p: Profile, code: u32) -> Option<Operator> {
    let mnemonic = lookup(p, code)?;
    let width = width(p, code) as u8;
    let token = metadata::kind(code);
    let prefix = prefix(code);
    let argument = match code {
        0x0e..=0x13 | 0xfe09..=0xfe0e => Argument::Variable,
        0x1f..=0x21 => Argument::Signed,
        0x22 | 0x23 => Argument::FloatBits,
        0x2b..=0x44 | 0xdd | 0xde => Argument::Target,
        0x45 => Argument::Switch,
        0xfe12 => Argument::Alignment,
        0xfe19 => Argument::Checks,
        0xf000..=0xf0ff if width == 1 => Argument::Conversion,
        0xf000..=0xf0ff if width == 4 => Argument::RuntimeIndex,
        _ if token.is_some() => Argument::Token,
        _ => Argument::None,
    };
    Some(Operator {
        code,
        mnemonic,
        argument,
        width,
        token,
        prefix,
        standalone: !prefix || p.options & RAW_PREFIXES != 0,
    })
}

fn slots() -> impl Iterator<Item = u32> + Clone {
    (0..=0xff).chain(0xf000..=0xf0ff).chain(0xfe00..=0xfeff)
}

/// Enumerate all assigned ECMA and dialect-private identities. Standalone
/// availability refers to the current grouping policy. Prefix identities
/// remain discoverable for use with grouped construction.
pub fn operators(p: Profile) -> Result<impl Iterator<Item = Operator> + Clone> {
    check(p)?;
    Ok(slots().filter_map(move |code| describe(p, code)))
}

/// Look up a single assigned operator descriptor by opcode ID `code` in `p`.
pub fn operator(p: Profile, code: u32) -> Result<Operator> {
    check(p)?;
    describe(p, code).ok_or(Error::Unsupported)
}

/// Select a single exact mnemonic. Compact spellings and short branch names
/// are distinct identities. Aliases and names from other maps are rejected.
pub fn named(p: Profile, mnemonic: &str) -> Result<Operator> {
    check(p)?;
    let code = slots()
        .find(|&code| lookup(p, code) == Some(mnemonic))
        .ok_or(Error::Unsupported)?;
    operator(p, code)
}
