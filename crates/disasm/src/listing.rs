use super::*;
use core::fmt;

/// Rendered UTF-8 text and the spans that make up that text.
#[cfg(feature = "alloc")]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Formatted {
    pub text: alloc::string::String,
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

/// A display adapter for the chosen dialect. Decoding never builds a string.
pub struct Display<'a>(pub &'a Instruction<'a>, pub Syntax);
impl fmt::Display for Display<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        format(self.0, self.1, out)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenKind {
    Word,
    Number,
    Punctuation,
    Space,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Token<'a> {
    pub kind: TokenKind,
    pub text: &'a str,
    pub offset: usize,
}
/// Lexical tokens include whitespace. Concatenation reproduces the exact dialect
/// spelling, including aliases. Use instruction operands for semantic roles.
pub struct Tokens<'a> {
    text: &'a str,
    pos: usize,
}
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

#[cfg(feature = "std")]
pub fn write_listing(
    decoder: &mut Decoder<'_>,
    syntax: Syntax,
    out: &mut impl std::io::Write,
) -> std::io::Result<()> {
    for result in decoder {
        let i = result.map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        writeln!(out, "{:016x}  {}", i.ip, Display(&i, syntax))?;
    }
    Ok(())
}
