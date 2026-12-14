//! Streaming, allocation-free formatting shared by every target.
//! A token is a span of UTF-8 bytes in the exact text sent to the writer.
//! Operand numbers always refer to the instruction, even when a dialect
//! reverses operands or an alias omits one.
use crate::Syntax;
use core::fmt::{self, Write};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Role {
    Space = 0,
    Punctuation,
    Mnemonic,
    Prefix,
    Register,
    Immediate,
    Displacement,
    Scale,
    Address,
    Symbol,
    Index,
    Depth,
    Decorator,
    Keyword,
    Bytes,
    Operator,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Part {
    pub offset: usize,
    pub len: usize,
    pub role: Role,
    pub operand: Option<u8>,
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Radix {
    #[default]
    Native,
    Decimal,
    Hex,
}

/// The default preserves the target's spelling. Radix applies to numeric
/// integer operands, not register numbers, indices, bit patterns or labels.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Options {
    pub syntax: Syntax,
    pub radix: Radix,
    pub uppercase_mnemonics: bool,
    pub uppercase_registers: bool,
    /// Suppress optional display aliases where the target offers both views.
    pub no_aliases: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum ReferenceKind {
    Target,
    Memory,
    Switch,
}

/// Resolution is restricted to explicit addresses. Switch entries share
/// the table operand and have distinct zero-based element indexes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reference {
    pub operand: u8,
    pub kind: ReferenceKind,
    pub address: u64,
    pub element: Option<usize>,
}

/// A literal name and an optional signed displacement. Callers are
/// responsible for choosing assembler-compatible names for their dialect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Symbol<'a> {
    pub name: &'a str,
    pub addend: i64,
}
impl<'a> Symbol<'a> {
    pub const fn new(name: &'a str) -> Self {
        Self { name, addend: 0 }
    }
}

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

pub struct Printer<'a, 's> {
    pub options: Options,
    sink: Sink<'a>,
    operand: Option<u8>,
    dialect: Syntax,
    observe: Option<&'a mut dyn FnMut(Part)>,
    resolve: Option<&'a mut Resolver<'a, 's>>,
}

impl<'a, 's> Printer<'a, 's> {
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

    pub fn operand(&mut self, index: usize) {
        self.operand = u8::try_from(index).ok();
    }

    pub fn clear_operand(&mut self) {
        self.operand = None;
    }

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

    pub fn tag(&mut self, role: Role, value: impl fmt::Display) -> fmt::Result {
        self.group(role, |out| write!(out, "{value}"))
    }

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

    pub fn symbol(&mut self, symbol: Symbol<'_>) -> fmt::Result {
        self.tag(Role::Symbol, symbol.name)?;
        if symbol.addend != 0 {
            self.tag(Role::Operator, if symbol.addend < 0 { "-" } else { "+" })?;
            self.numeric(Role::Displacement, symbol.addend.unsigned_abs(), false)?;
        }
        Ok(())
    }

    pub fn address(&mut self, address: u64, kind: ReferenceKind) -> fmt::Result {
        if let Some(s) = self.resolve(kind, address, None) {
            self.symbol(s)
        } else {
            self.numeric(Role::Address, address, true)
        }
    }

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

    pub fn unsigned(&mut self, n: u64) -> fmt::Result {
        self.numeric(Role::Immediate, n, false)
    }
    pub fn hex(&mut self, n: u64) -> fmt::Result {
        self.numeric(Role::Immediate, n, true)
    }
    pub fn signed(&mut self, role: Role, n: i64, hex: bool) -> fmt::Result {
        if n < 0 {
            self.tag(Role::Operator, "-")?;
        }
        self.numeric(role, n.unsigned_abs(), hex)
    }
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
