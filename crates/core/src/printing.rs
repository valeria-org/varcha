//! Streaming, allocation-free formatting shared by every target.
//! A token is a span of UTF-8 bytes in the exact text sent to the writer.
//! Operand numbers always refer to the instruction, even when a dialect
//! reverses operands or an alias omits one.
//!
//! A backend's `render` function writes one instruction through a
//! [`Printer`], which forwards the text to any [`core::fmt::Write`] sink,
//! reports each token as a [`Part`] to an optional observer and offers
//! addresses to an optional [`Resolver`].
//!
//! # Examples
//!
//! Collect token spans while writing:
//!
//! ```
//! use varcha_core::printing::{Options, Part, Printer, Role};
//! use varcha_core::{Syntax, Target};
//!
//! let mut text = String::new();
//! let mut parts = Vec::new();
//! let mut observe = |p: Part| parts.push(p);
//! let mut out = Printer::new(&mut text, Options::default(), None, Some(&mut observe));
//! out.begin(Target::X86);
//! out.tag(Role::Mnemonic, "ret").unwrap();
//! out.separator(true).unwrap();
//! out.operand(0);
//! out.unsigned(8).unwrap();
//! drop(out);
//! assert_eq!(text, "ret 8");
//! assert_eq!(parts[0].role, Role::Mnemonic);
//! assert_eq!((parts[2].offset, parts[2].len, parts[2].operand), (4, 1, Some(0)));
//! ```
use crate::Syntax;
use core::fmt::{self, Write};

/// What a token of formatted text represents.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Role {
    /// Whitespace.
    Space = 0,
    /// Brackets, commas and other syntax characters.
    Punctuation,
    /// The instruction name.
    Mnemonic,
    /// A prefix such as `lock` or `rep`.
    Prefix,
    /// A register name.
    Register,
    /// An immediate value.
    Immediate,
    /// A memory displacement or a symbol addend.
    Displacement,
    /// The scale factor of a memory index.
    Scale,
    /// An absolute address that no resolver named.
    Address,
    /// A symbol name supplied by the resolver.
    Symbol,
    /// An element, lane or field index.
    Index,
    /// A structured nesting depth.
    Depth,
    /// A decorator, such as an x86 writemask or rounding mode or an A64
    /// extend or shift name.
    Decorator,
    /// A keyword, such as a size name or a condition, or other untagged words.
    Keyword,
    /// Raw data bytes, such as an x86 `db` listing.
    Bytes,
    /// An arithmetic operator such as `+`, `-`, `*` or `=`.
    Operator,
}

/// One token of formatted text, reported to the printer's observer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Part {
    /// Offset in bytes of the token's first byte, counted from the first byte
    /// written through the printer.
    pub offset: usize,
    /// Length of the token in bytes. Never zero.
    pub len: usize,
    /// What the token represents.
    pub role: Role,
    /// Explicit operand slot the token belongs to, or `None` for text outside
    /// any explicit operand.
    pub operand: Option<u8>,
}

/// Radix of integer operands.
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Radix {
    /// The target's own choice for each field.
    #[default]
    Native,
    /// Decimal for every covered field.
    Decimal,
    /// Hexadecimal for every covered field.
    Hex,
}

/// The default preserves the target's spelling. Radix applies to numeric
/// integer operands, not register numbers, indices, bit patterns or labels.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// Listing dialect. Only x86 uses it.
    pub syntax: Syntax,
    /// Radix of integer operands.
    pub radix: Radix,
    /// Write mnemonics and prefixes in uppercase ASCII.
    pub uppercase_mnemonics: bool,
    /// Write register names in uppercase ASCII.
    pub uppercase_registers: bool,
    /// Suppress optional display aliases where the target offers both views.
    pub no_aliases: bool,
}

/// The kind of address offered to a [`Resolver`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum ReferenceKind {
    /// An explicit branch or call target.
    Target,
    /// The known absolute address of a memory operand, such as a PC-relative
    /// operand.
    Memory,
    /// An entry of an indexed switch table.
    Switch,
}

/// Resolution is restricted to explicit addresses. Switch entries share
/// the table operand and have distinct zero-based element indexes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reference {
    /// Explicit operand slot holding the address.
    pub operand: u8,
    /// What kind of address this is.
    pub kind: ReferenceKind,
    /// The absolute address.
    pub address: u64,
    /// Zero-based entry index for [`ReferenceKind::Switch`], otherwise `None`.
    pub element: Option<usize>,
}

/// A literal name and an optional signed displacement. Callers are
/// responsible for choosing assembler-compatible names for their dialect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Symbol<'a> {
    /// The name, written literally. An empty name counts as unresolved.
    pub name: &'a str,
    /// Signed offset from the symbol, written after the name when nonzero.
    pub addend: i64,
}
impl<'a> Symbol<'a> {
    /// The symbol `name` with no addend.
    pub const fn new(name: &'a str) -> Self {
        Self { name, addend: 0 }
    }
}

/// A callback that names an address. Returning `None`, or a symbol with an
/// empty name, keeps the numeric spelling.
pub type Resolver<'a, 's> = dyn FnMut(Reference) -> Option<Symbol<'s>> + 'a;

/// Counts writes without storing text. Only ASCII instruction names and
/// registers undergo case conversion. UTF-8 symbol bytes pass through intact.
struct Sink<'a> {
    out: &'a mut dyn Write,
    pos: usize,
    upper: bool,
}
impl Write for Sink<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let next = self.pos.checked_add(s.len()).ok_or(fmt::Error)?;
        if self.upper {
            for c in s.chars() {
                self.out.write_char(c.to_ascii_uppercase())?;
            }
        } else {
            self.out.write_str(s)?;
        }
        self.pos = next;
        Ok(())
    }
}

/// A formatting session over a [`core::fmt::Write`] sink.
///
/// It tracks the byte offset of everything written, applies the case
/// options, reports tokens to the observer and passes addresses to the
/// resolver. Call [`Printer::begin`] before each instruction. A printer can be
/// reused across instructions and targets; offsets continue from the first
/// byte ever written through it.
pub struct Printer<'a, 's> {
    /// Options applied to the text written through this printer.
    pub options: Options,
    sink: Sink<'a>,
    operand: Option<u8>,
    dialect: Syntax,
    observe: Option<&'a mut dyn FnMut(Part)>,
    resolve: Option<&'a mut Resolver<'a, 's>>,
}

impl<'a, 's> Printer<'a, 's> {
    /// A printer writing to `out` with `options`, an optional address
    /// resolver and an optional token observer.
    pub fn new(
        out: &'a mut dyn Write,
        options: Options,
        resolve: Option<&'a mut Resolver<'a, 's>>,
        observe: Option<&'a mut dyn FnMut(Part)>,
    ) -> Self {
        Self {
            options,
            sink: Sink {
                out,
                pos: 0,
                upper: false,
            },
            operand: None,
            dialect: Syntax::Default,
            resolve,
            observe,
        }
    }

    /// A printer with the default options for `syntax`, no resolver and no
    /// observer.
    pub fn plain(out: &'a mut dyn Write, syntax: Syntax) -> Self {
        Self::new(
            out,
            Options {
                syntax,
                ..Options::default()
            },
            None,
            None,
        )
    }

    /// True when no span observer and no resolver are attached. A backend
    /// can then write plain text without reporting tokens.
    pub fn is_plain(&self) -> bool {
        self.observe.is_none() && self.resolve.is_none()
    }

    /// Begin another instruction. Preserve stream offsets across targets.
    pub fn begin(&mut self, target: crate::Target) {
        self.clear_operand();
        self.dialect = if target == crate::Target::X86 {
            self.options.syntax
        } else {
            Syntax::Default
        };
    }

    /// Attribute the following tokens to explicit operand slot `index`.
    /// An index above 255 attributes them to no operand.
    pub fn operand(&mut self, index: usize) {
        self.operand = u8::try_from(index).ok();
    }

    /// Attribute the following tokens to no explicit operand.
    pub fn clear_operand(&mut self) {
        self.operand = None;
    }

    /// Write the separator before an operand and clear the operand slot: a
    /// space before the first operand, then `", "`, or `","` in
    /// [`Syntax::Fast`].
    pub fn separator(&mut self, first: bool) -> fmt::Result {
        self.clear_operand();
        self.write_str(if first {
            " "
        } else if self.dialect == Syntax::Fast {
            ","
        } else {
            ", "
        })
    }

    fn report(&mut self, start: usize, role: Role) {
        if start != self.sink.pos
            && let Some(observe) = self.observe.as_mut()
        {
            observe(Part {
                offset: start,
                len: self.sink.pos - start,
                role,
                operand: self.operand,
            });
        }
    }

    /// Keep a composite spelling such as a register or a width-suffixed
    /// mnemonic together even when fmt emits it through several writes.
    pub fn group(
        &mut self,
        role: Role,
        f: impl FnOnce(&mut dyn Write) -> fmt::Result,
    ) -> fmt::Result {
        let start = self.sink.pos;
        self.sink.upper = match role {
            Role::Mnemonic | Role::Prefix => self.options.uppercase_mnemonics,
            Role::Register => self.options.uppercase_registers,
            _ => false,
        };
        let res = f(&mut self.sink);
        self.sink.upper = false;
        res?;
        self.report(start, role);
        Ok(())
    }

    /// Write `value` as one token with `role`.
    pub fn tag(&mut self, role: Role, value: impl fmt::Display) -> fmt::Result {
        self.group(role, |out| write!(out, "{value}"))
    }

    /// Ask the resolver to name `address`, attributed to the current operand.
    ///
    /// Returns `None` when no operand slot is set, no resolver is attached,
    /// the resolver declines or it returns an empty name.
    pub fn resolve(
        &mut self,
        kind: ReferenceKind,
        address: u64,
        element: Option<usize>,
    ) -> Option<Symbol<'s>> {
        let reference = Reference {
            operand: self.operand?,
            kind,
            address,
            element,
        };
        self.resolve.as_mut()?(reference).filter(|s| !s.name.is_empty())
    }

    /// Write a symbol name, followed by its addend as `+n` or `-n` when the
    /// addend is nonzero.
    pub fn symbol(&mut self, symbol: Symbol<'_>) -> fmt::Result {
        self.tag(Role::Symbol, symbol.name)?;
        if symbol.addend != 0 {
            self.tag(Role::Operator, if symbol.addend < 0 { "-" } else { "+" })?;
            self.numeric(Role::Displacement, symbol.addend.unsigned_abs(), false)?;
        }
        Ok(())
    }

    /// Write `address` as the resolver's symbol, or as a [`Role::Address`]
    /// number with `hex` set when it is not resolved.
    pub fn address(&mut self, address: u64, kind: ReferenceKind) -> fmt::Result {
        if let Some(s) = self.resolve(kind, address, None) {
            self.symbol(s)
        } else {
            self.numeric(Role::Address, address, true)
        }
    }

    /// Write `n` as one token with `role`.
    ///
    /// [`Radix::Decimal`] writes decimal and [`Radix::Hex`] hexadecimal. With
    /// [`Radix::Native`], `hex` is the target's choice for the field, except
    /// that the x86 [`Syntax::Fast`] dialect always writes uppercase digits with
    /// an `h` suffix. Other hexadecimal numbers are written as `0x…`, or with
    /// an `h` suffix in the x86 [`Syntax::Masm`] dialect.
    pub fn numeric(&mut self, role: Role, n: u64, hex: bool) -> fmt::Result {
        match self.options.radix {
            Radix::Decimal => self.tag(role, n),
            Radix::Native if self.dialect == Syntax::Fast => {
                // At most sixteen digits, a disambiguating zero and the suffix.
                let mut buf = [b'0'; 18];
                buf[17] = b'h';
                let mut start = 17;
                let mut value = n;
                loop {
                    start -= 1;
                    buf[start] = b"0123456789ABCDEF"[(value & 15) as usize];
                    value >>= 4;
                    if value == 0 {
                        break;
                    }
                }
                start -= usize::from(buf[start] > b'9');
                let text = core::str::from_utf8(&buf[start..]).map_err(|_| fmt::Error)?;
                self.group(role, |out| out.write_str(text))
            }
            Radix::Native if !hex => self.tag(role, n),
            _ if self.dialect == Syntax::Masm => {
                if n != 0 && n >> ((n.ilog2() / 4) * 4) >= 10 {
                    self.tag(role, format_args!("0{n:x}h"))
                } else {
                    self.tag(role, format_args!("{n:x}h"))
                }
            }
            _ => self.tag(role, format_args!("0x{n:x}")),
        }
    }

    /// Write an unsigned immediate through [`Printer::numeric`] with `hex` unset.
    pub fn unsigned(&mut self, n: u64) -> fmt::Result {
        self.numeric(Role::Immediate, n, false)
    }
    /// Write an unsigned immediate through [`Printer::numeric`] with `hex` set.
    pub fn hex(&mut self, n: u64) -> fmt::Result {
        self.numeric(Role::Immediate, n, true)
    }
    /// Write a signed number: a `-` [`Role::Operator`] token for a negative
    /// value, then its magnitude as in [`Printer::numeric`].
    pub fn signed(&mut self, role: Role, n: i64, hex: bool) -> fmt::Result {
        if n < 0 {
            self.tag(Role::Operator, "-")?;
        }
        self.numeric(role, n.unsigned_abs(), hex)
    }
    /// Write a signed immediate through [`Printer::signed`] with `hex` unset.
    pub fn integer(&mut self, n: i64) -> fmt::Result {
        self.signed(Role::Immediate, n, false)
    }
}

// Backends use explicit tags for semantic atoms. Untagged syntax such as
// brackets and pointer qualifiers still occupies exact, nonoverlapping spans.
impl Write for Printer<'_, '_> {
    fn write_str(&mut self, mut s: &str) -> fmt::Result {
        if self.observe.is_none() {
            return self.sink.write_str(s);
        }
        while let Some(c) = s.chars().next() {
            let role = if c.is_whitespace() {
                Role::Space
            } else if c.is_alphanumeric() || c == '_' {
                Role::Keyword
            } else if matches!(c, '+' | '-' | '*' | '=') {
                Role::Operator
            } else {
                Role::Punctuation
            };
            let n = match role {
                Role::Space => s.find(|x: char| !x.is_whitespace()),
                Role::Keyword => s.find(|x: char| !(x.is_alphanumeric() || x == '_')),
                _ => Some(c.len_utf8()),
            }
            .unwrap_or(s.len());
            let start = self.sink.pos;
            self.sink.write_str(&s[..n])?;
            self.report(start, role);
            s = &s[n..];
        }
        Ok(())
    }
}
