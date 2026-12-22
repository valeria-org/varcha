use super::*;
use core::fmt;

/// Rendered UTF-8 text and the spans that make up that text.
#[cfg(feature = "alloc")]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Formatted {
    /// The rendered text.
    pub text: alloc::string::String,
    /// The token spans of `text`, in order.
    pub parts: alloc::vec::Vec<printing::Part>,
}

/// Render once, invoking the resolver only for address-bearing operands.
/// Use `render` with a caller-provided `printing::Printer` without an allocator.
#[cfg(feature = "alloc")]
pub fn render_owned<'s>(
    i: &Instruction<'_>,
    options: printing::Options,
    mut resolve: impl FnMut(printing::Reference) -> Option<printing::Symbol<'s>>,
) -> Result<Formatted> {
    let mut result = Formatted::default();
    render(
        i,
        &mut printing::Printer::new(
            &mut result.text,
            options,
            Some(&mut resolve),
            Some(&mut |part| result.parts.push(part)),
        ),
    )
    .map_err(|_| Error::Unsupported)?;
    Ok(result)
}

/// A display adapter that prints an instruction in the chosen dialect.
/// Decoding never builds a string.
pub struct InstructionText<'a>(pub &'a Instruction<'a>, pub Syntax);
impl fmt::Display for InstructionText<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        format(self.0, self.1, out)
    }
}

/// A display adapter for a packed [`x86::Inst`] without expanding it.
/// Pass the encoded source bytes, or an empty slice for an edited record.
#[cfg(feature = "x86")]
pub struct X86InstText<'a>(pub &'a x86::Inst, pub &'a [u8], pub Syntax);
#[cfg(feature = "x86")]
impl fmt::Display for X86InstText<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        x86::format_inst(self.0, self.1, self.2, out)
    }
}

/// A display adapter for an owned [`arm::Inst`] without expanding it.
#[cfg(feature = "arm")]
pub struct ArmInstText<'a>(pub &'a arm::Inst, pub Profile);
#[cfg(feature = "arm")]
impl fmt::Display for ArmInstText<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        arm::format_inst(self.0, self.1, out)
    }
}

/// A display adapter for an owned [`cil::Inst`] without expanding it.
#[cfg(feature = "cil")]
pub struct CilInstText<'a>(pub &'a cil::Inst);
#[cfg(feature = "cil")]
impl fmt::Display for CilInstText<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        cil::format_inst(self.0, out)
    }
}

/// A display adapter for an owned [`evm::Inst`] without expanding it.
#[cfg(feature = "evm")]
pub struct EvmInstText<'a>(pub &'a evm::Inst);
#[cfg(feature = "evm")]
impl fmt::Display for EvmInstText<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        evm::format_inst(self.0, out)
    }
}

/// A display adapter for an owned [`lua::Inst`] without expanding it.
#[cfg(feature = "lua")]
pub struct LuaInstText<'a>(pub &'a lua::Inst);
#[cfg(feature = "lua")]
impl fmt::Display for LuaInstText<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        lua::format_inst(self.0, out)
    }
}

/// A display adapter for an owned [`cpython::Inst`] without expanding it.
#[cfg(feature = "cpython")]
pub struct CPythonInstText<'a>(pub &'a cpython::Inst);
#[cfg(feature = "cpython")]
impl fmt::Display for CPythonInstText<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        cpython::format_inst(self.0, out)
    }
}

/// A display adapter for an owned [`wasm::Inst`] without expanding it.
#[cfg(feature = "wasm")]
pub struct WasmInstText<'a>(pub &'a wasm::Inst);
#[cfg(feature = "wasm")]
impl fmt::Display for WasmInstText<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        wasm::format_inst(self.0, out)
    }
}

/// A display adapter for an owned [`riscv::Inst`] without expanding it.
#[cfg(feature = "riscv")]
pub struct RiscvInstText<'a>(pub &'a riscv::Inst);
#[cfg(feature = "riscv")]
impl fmt::Display for RiscvInstText<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        riscv::format_inst(self.0, out)
    }
}

/// A display adapter for an owned [`mips::Inst`] without expanding it.
#[cfg(feature = "mips")]
pub struct MipsInstText<'a>(pub &'a mips::Inst, pub Syntax);
#[cfg(feature = "mips")]
impl fmt::Display for MipsInstText<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        mips::format_inst(self.0, self.1, out)
    }
}

/// A display adapter for an owned [`power::Inst`] without expanding it.
#[cfg(feature = "power")]
pub struct PowerInstText<'a>(pub &'a power::Inst, pub Syntax);
#[cfg(feature = "power")]
impl fmt::Display for PowerInstText<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        power::format_inst(self.0, self.1, out)
    }
}

/// A display adapter for a [`NativeRecord`] without expanding it.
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
pub struct NativeRecordText<'a>(pub &'a NativeRecord, pub Profile, pub &'a [u8], pub Syntax);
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
impl fmt::Display for NativeRecordText<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.format(self.1, self.2, self.3, out)
    }
}

/// The lexical class of a [`Token`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenKind {
    /// Starts with a letter or `_` and continues with letters, digits, `_`
    /// or `.`.
    Word,
    /// Starts with an ASCII digit and continues with letters, digits, `_`
    /// or `.`.
    Number,
    /// One character that is not whitespace, a letter, an ASCII digit or `_`.
    Punctuation,
    /// A run of whitespace.
    Space,
}
/// One lexical token of a formatted listing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Token<'a> {
    /// The lexical class.
    pub kind: TokenKind,
    /// The token's text.
    pub text: &'a str,
    /// Offset in bytes of the token in the listing.
    pub offset: usize,
}
/// Lexical tokens include whitespace. Concatenation reproduces the exact dialect
/// spelling, including aliases. Use instruction operands for semantic roles.
pub struct Tokens<'a> {
    text: &'a str,
    pos: usize,
}
/// Format `i` into `scratch` and split the text into lexical [`Token`]s.
///
/// # Errors
///
/// The errors of [`format_into`], including [`Error::Capacity`] when
/// `scratch` is too short.
pub fn tokens<'a>(
    i: &Instruction<'_>,
    syntax: Syntax,
    scratch: &'a mut [u8],
) -> Result<Tokens<'a>> {
    Ok(Tokens {
        text: format_into(i, syntax, scratch)?,
        pos: 0,
    })
}
impl<'a> Iterator for Tokens<'a> {
    type Item = Token<'a>;
    fn next(&mut self) -> Option<Self::Item> {
        let offset = self.pos;
        let tail = &self.text[offset..];
        let c = tail.chars().next()?;
        let kind = if c.is_whitespace() {
            TokenKind::Space
        } else if c.is_ascii_digit() {
            TokenKind::Number
        } else if c.is_alphabetic() || c == '_' {
            TokenKind::Word
        } else {
            TokenKind::Punctuation
        };
        self.pos += c.len_utf8();
        for ch in tail.chars().skip(1) {
            let join = match kind {
                TokenKind::Punctuation => false,
                TokenKind::Space => ch.is_whitespace(),
                _ => ch.is_alphanumeric() || matches!(ch, '_' | '.'),
            };
            if !join {
                break;
            }
            self.pos += ch.len_utf8()
        }
        Some(Token {
            kind,
            text: &self.text[offset..self.pos],
            offset,
        })
    }
}
/// Append resolved symbols to the native spelling. Never interpret ordinary
/// integers as addresses. The callback receives operand number and address.
pub fn with_symbols<'s>(
    i: &Instruction<'_>,
    syntax: Syntax,
    mut resolve: impl FnMut(usize, u64) -> Option<&'s str>,
    out: &mut dyn fmt::Write,
) -> fmt::Result {
    format(i, syntax, out)?;
    for (index, op) in i.operands().iter().enumerate() {
        let address = match op {
            Operand::Target(v) => *v,
            Operand::Mem(Memory {
                target: Some(v), ..
            }) => *v,
            _ => continue,
        };
        if let Some(name) = resolve(index, address) {
            write!(out, " <{name}>")?
        }
    }
    Ok(())
}

/// Write one line per instruction of `decoder`: the address as 16 hex digits,
/// two spaces and the listing in `syntax`.
///
/// # Errors
///
/// Returns the writer's error, or an [`std::io::ErrorKind::InvalidData`]
/// error wrapping the [`Fault`] of the first instruction that fails to decode.
#[cfg(feature = "std")]
pub fn write_listing(
    decoder: &mut Decoder<'_>,
    syntax: Syntax,
    out: &mut impl std::io::Write,
) -> std::io::Result<()> {
    for result in decoder {
        let i = result.map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        writeln!(out, "{:016x}  {}", i.ip, InstructionText(&i, syntax))?;
    }
    Ok(())
}
