//! Direct writes for A64 text. `Printer::begin` selects the default dialect
//! for every target other than x86, so A64 numbers follow only the radix
//! option. Each helper writes the same bytes and reports the same token span
//! as the `Printer` method it replaces, without the `core::fmt` machinery.
//!
//! A64 text goes to an [`Out`]: the shared `Printer`, which reports spans,
//! resolves addresses and applies every option, or a plain [`Text`] line,
//! which has the default options and writes its bytes once.
use crate::FpView;
use core::fmt::{Display, Result as Fmt, Write};
use varcha_core::printing::{Options, Printer, Radix, ReferenceKind, Role};

/// A writer of A64 text pieces.
pub(crate) trait Piece: Write {
    /// The decimal digits of `n`, written at once.
    #[inline]
    fn digits(&mut self, n: u64) -> Fmt {
        digits(self, n)
    }
    /// FP or Advanced SIMD register `k` of a view: the element letter and
    /// number of a scalar, otherwise V, the number, and the lane count and
    /// element letter after a dot.
    #[inline]
    fn fp(&mut self, view: FpView, k: u8) -> Fmt {
        let letter = match view.element_bits() {
            8 => 'b',
            16 => 'h',
            32 => 's',
            64 => 'd',
            _ => 'q',
        };
        if matches!(
            view,
            FpView::B | FpView::H | FpView::S | FpView::D | FpView::Q
        ) {
            self.write_char(letter)?;
            self.digits(k.into())
        } else {
            self.write_char('v')?;
            self.digits(k.into())?;
            self.write_char('.')?;
            self.digits(view.lanes().into())?;
            self.write_char(letter)
        }
    }
}

/// The text of [`Piece::fp`] by view discriminant: the bank letter, then
/// the arrangement padded to four bytes and its length.
const FP_TEXT: [(u8, [u8; 4], u8); 15] = [
    (b'b', *b"    ", 0),
    (b'h', *b"    ", 0),
    (b's', *b"    ", 0),
    (b'd', *b"    ", 0),
    (b'q', *b"    ", 0),
    (b'v', *b".8b ", 3),
    (b'v', *b".16b", 4),
    (b'v', *b".4h ", 3),
    (b'v', *b".8h ", 3),
    (b'v', *b".2s ", 3),
    (b'v', *b".4s ", 3),
    (b'v', *b".1d ", 3),
    (b'v', *b".2d ", 3),
    (b'v', *b".1q ", 3),
    (b'v', *b".2h ", 3),
];

impl Piece for Printer<'_, '_> {}
impl Piece for Token {}

/// A destination for A64 text. Every method behaves as the `Printer`
/// method of the same name.
pub(crate) trait Out: Piece {
    /// The writer inside a token group.
    type Group: Piece;
    fn options(&self) -> &Options;
    fn group<F: FnOnce(&mut Self::Group) -> Fmt>(&mut self, role: Role, f: F) -> Fmt;
    fn operand(&mut self, index: usize);
    fn clear_operand(&mut self);
    fn separator(&mut self, first: bool) -> Fmt;
    /// As `Printer::tag`.
    fn tag(&mut self, role: Role, value: impl Display) -> Fmt;
    /// As `Printer::address`, through [`number`] when unresolved.
    fn address(&mut self, address: u64, kind: ReferenceKind) -> Fmt;
    /// A64 register `id` as one token, or `None` to spell it piece by
    /// piece in a group.
    #[inline]
    fn register(&mut self, id: u16) -> Option<Fmt> {
        let _ = id;
        None
    }
    /// A64 register `id` and `suffix` as one token, or `None` as for
    /// [`Out::register`].
    #[inline]
    fn register_with(&mut self, id: u16, suffix: &str) -> Option<Fmt> {
        let _ = (id, suffix);
        None
    }
    /// The decimal digits of `n` as one token.
    #[inline]
    fn decimal(&mut self, role: Role, n: u64) -> Fmt {
        let mut buf = [0; 20];
        text(self, role, decimal(n, &mut buf))
    }
    /// `0x` and the hexadecimal digits of `n` as one token.
    #[inline]
    fn hexadecimal(&mut self, role: Role, n: u64) -> Fmt {
        let mut buf = [0; 20];
        text(self, role, hexadecimal(n, &mut buf))
    }
}

impl<'a, 's> Out for Printer<'a, 's> {
    type Group = Token;
    #[inline]
    fn options(&self) -> &Options {
        &self.options
    }
    /// Collect the group's text, then write it as one printer group, so
    /// that case conversion and spans follow the printer. Text written
    /// before an error is still written, without a span, as the printer
    /// does.
    fn group<F: FnOnce(&mut Token) -> Fmt>(&mut self, role: Role, f: F) -> Fmt {
        let mut token = Token::default();
        let r = f(&mut token);
        let text = token.as_str()?;
        Printer::group(self, role, |w| {
            w.write_str(text)?;
            r
        })
    }
    #[inline]
    fn operand(&mut self, index: usize) {
        Printer::operand(self, index)
    }
    #[inline]
    fn clear_operand(&mut self) {
        Printer::clear_operand(self)
    }
    #[inline]
    fn separator(&mut self, first: bool) -> Fmt {
        Printer::separator(self, first)
    }
    #[inline]
    fn tag(&mut self, role: Role, value: impl Display) -> Fmt {
        Printer::tag(self, role, value)
    }
    fn address(&mut self, address: u64, kind: ReferenceKind) -> Fmt {
        match self.resolve(kind, address, None) {
            Some(s) => self.symbol(s),
            None => number(self, Role::Address, address, true),
        }
    }
}

/// The text of one printer group. A64 tokens are names and numbers, far
/// shorter than the buffer.
pub(crate) struct Token {
    buf: [u8; 64],
    len: usize,
}

impl Default for Token {
    #[inline]
    fn default() -> Self {
        Self {
            buf: [0; 64],
            len: 0,
        }
    }
}

impl Token {
    fn as_str(&self) -> Result<&str, core::fmt::Error> {
        core::str::from_utf8(&self.buf[..self.len]).map_err(|_| core::fmt::Error)
    }
}

impl Write for Token {
    fn write_str(&mut self, s: &str) -> Fmt {
        let end = self.len + s.len();
        let dst = self.buf.get_mut(self.len..end).ok_or(core::fmt::Error)?;
        dst.copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

/// Decimal digits of `n`.
pub(crate) fn decimal(n: u64, buf: &mut [u8; 20]) -> &str {
    let mut at = buf.len();
    let mut v = n;
    loop {
        at -= 1;
        buf[at] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    core::str::from_utf8(&buf[at..]).unwrap_or_default()
}

/// `0x` and the lower-case hexadecimal digits of `n`.
fn hexadecimal(n: u64, buf: &mut [u8; 20]) -> &str {
    let mut at = buf.len();
    let mut v = n;
    loop {
        at -= 1;
        buf[at] = b"0123456789abcdef"[(v & 15) as usize];
        v >>= 4;
        if v == 0 {
            break;
        }
    }
    at -= 2;
    buf[at] = b'0';
    buf[at + 1] = b'x';
    core::str::from_utf8(&buf[at..]).unwrap_or_default()
}

/// Write the decimal digits of `n` to a plain writer.
#[inline]
pub(crate) fn digits<W: Write + ?Sized>(w: &mut W, n: u64) -> Fmt {
    if n < 100 {
        return w.write_str(small(n as u8));
    }
    let mut buf = [0; 20];
    w.write_str(decimal(n, &mut buf))
}

/// The decimal digits of numbers below 100.
pub(super) const SMALL: [[u8; 2]; 100] = {
    let mut t = [[0; 2]; 100];
    let mut n = 0;
    while n < 100 {
        t[n] = [b'0' + (n / 10) as u8, b'0' + (n % 10) as u8];
        n += 1;
    }
    t
};

/// `n` in decimal for `n` below 100.
#[inline]
fn small(n: u8) -> &'static str {
    let d = &SMALL[usize::from(n % 100)];
    let s = if n < 10 { &d[1..] } else { &d[..] };
    core::str::from_utf8(s).unwrap_or_default()
}

/// As `Printer::tag` with a string.
#[inline]
pub(crate) fn text<O: Out + ?Sized>(o: &mut O, role: Role, s: &str) -> Fmt {
    o.group(role, |w| w.write_str(s))
}

/// As `Printer::tag` with an integer, which is always decimal.
#[inline]
pub(crate) fn index<O: Out + ?Sized>(o: &mut O, role: Role, n: impl Into<u64>) -> Fmt {
    o.decimal(role, n.into())
}

/// As `Printer::numeric` in the default dialect.
#[inline]
pub(crate) fn number<O: Out + ?Sized>(o: &mut O, role: Role, n: u64, hex: bool) -> Fmt {
    let radix = o.options().radix;
    if radix == Radix::Decimal || radix == Radix::Native && !hex {
        o.decimal(role, n)
    } else {
        o.hexadecimal(role, n)
    }
}

#[inline]
pub(crate) fn unsigned<O: Out + ?Sized>(o: &mut O, n: u64) -> Fmt {
    number(o, Role::Immediate, n, false)
}

#[inline]
pub(crate) fn hex<O: Out + ?Sized>(o: &mut O, n: u64) -> Fmt {
    number(o, Role::Immediate, n, true)
}

#[inline]
pub(crate) fn signed<O: Out + ?Sized>(o: &mut O, role: Role, n: i64, hex: bool) -> Fmt {
    if n < 0 {
        text(o, Role::Operator, "-")?;
    }
    number(o, role, n.unsigned_abs(), hex)
}

#[inline]
pub(crate) fn integer<O: Out + ?Sized>(o: &mut O, n: i64) -> Fmt {
    signed(o, Role::Immediate, n, false)
}

/// As `Printer::address`.
#[inline]
pub(crate) fn address<O: Out + ?Sized>(o: &mut O, address: u64, kind: ReferenceKind) -> Fmt {
    o.address(address, kind)
}

const CAP: usize = 128;
/// Short lines are checked as one aligned block of this size.
const WINDOW: usize = 64;

/// The line buffer, aligned so the UTF-8 check takes whole words.
#[repr(C, align(16))]
struct Block([u8; CAP]);

/// Plain text with the default options, no spans and no resolver. The
/// line is written to the destination once, or early when it exceeds the
/// buffer.
pub(crate) struct Text<'w> {
    buf: Block,
    len: usize,
    out: &'w mut dyn Write,
    failed: bool,
}

/// The options of a plain line.
const DEFAULTS: Options = Options {
    syntax: varcha_core::Syntax::Default,
    radix: Radix::Native,
    uppercase_mnemonics: false,
    uppercase_registers: false,
    no_aliases: false,
};

impl<'w> Text<'w> {
    #[inline]
    pub(crate) fn new(out: &'w mut dyn Write) -> Self {
        Self {
            buf: Block([0; CAP]),
            len: 0,
            out,
            failed: false,
        }
    }
    /// Write the line and return `result`, or the destination's error.
    /// Text written before an error is written too, as a printer would
    /// have.
    #[inline]
    pub(crate) fn finish(&mut self, result: Fmt) -> Fmt {
        self.flush();
        if self.failed {
            return Err(core::fmt::Error);
        }
        result
    }
    #[inline(never)]
    fn flush(&mut self) {
        let len = core::mem::take(&mut self.len);
        // The UTF-8 check costs about as much as a short line. A fixed,
        // aligned window keeps it short: bytes after the line are zero, or
        // text of an earlier part when a long line was split.
        let window = if len <= 32 {
            32
        } else if len <= WINDOW {
            WINDOW
        } else {
            len
        };
        let text = core::str::from_utf8(&self.buf.0[..window])
            .ok()
            .and_then(|block| block.get(..len))
            .or_else(|| core::str::from_utf8(&self.buf.0[..len]).ok());
        match text {
            Some("") => (),
            Some(s) => {
                if self.out.write_str(s).is_err() {
                    self.failed = true;
                }
            }
            None => self.failed = true,
        }
    }
    #[cold]
    #[inline(never)]
    fn spill(&mut self, s: &str) -> Fmt {
        self.flush();
        if s.len() <= CAP {
            self.put_long(s)
        } else if self.out.write_str(s).is_err() {
            self.failed = true;
            Err(core::fmt::Error)
        } else {
            Ok(())
        }
    }
    #[inline(always)]
    fn put(&mut self, s: &str) -> Fmt {
        let b = s.as_bytes();
        let n = b.len();
        let at = self.len;
        // Short pieces use two overlapping fixed-size copies instead of a
        // call to memcpy.
        if n <= 16
            && let Some(dst) = self.buf.0.get_mut(at..at + 16)
        {
            if n >= 8 {
                let head: [u8; 8] = b[..8].try_into().unwrap_or_default();
                let tail: [u8; 8] = b[n - 8..].try_into().unwrap_or_default();
                dst[n - 8..n].copy_from_slice(&tail);
                dst[..8].copy_from_slice(&head);
            } else if n >= 4 {
                let head: [u8; 4] = b[..4].try_into().unwrap_or_default();
                let tail: [u8; 4] = b[n - 4..].try_into().unwrap_or_default();
                dst[n - 4..n].copy_from_slice(&tail);
                dst[..4].copy_from_slice(&head);
            } else {
                for (d, c) in dst.iter_mut().zip(b) {
                    *d = *c;
                }
            }
            self.len = at + n;
            return Ok(());
        }
        self.put_long(s)
    }
    #[inline(never)]
    fn put_long(&mut self, s: &str) -> Fmt {
        let end = self.len + s.len();
        let Some(dst) = self.buf.0.get_mut(self.len..end) else {
            return self.spill(s);
        };
        dst.copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
    #[inline(always)]
    fn byte(&mut self, b: u8) -> Fmt {
        if let Some(dst) = self.buf.0.get_mut(self.len) {
            *dst = b;
            self.len += 1;
            Ok(())
        } else {
            self.spill(core::str::from_utf8(&[b]).map_err(|_| core::fmt::Error)?)
        }
    }
}

impl Write for Text<'_> {
    #[inline(always)]
    fn write_str(&mut self, s: &str) -> Fmt {
        self.put(s)
    }
    #[inline(always)]
    fn write_char(&mut self, c: char) -> Fmt {
        if c.is_ascii() {
            self.byte(c as u8)
        } else {
            self.put(c.encode_utf8(&mut [0; 4]))
        }
    }
}

impl Piece for Text<'_> {
    #[inline(always)]
    fn digits(&mut self, n: u64) -> Fmt {
        let at = self.len;
        if n < 100
            && let Some(dst) = self.buf.0.get_mut(at..at + 2)
        {
            let d = SMALL[n as usize];
            if n < 10 {
                dst[0] = d[1];
                self.len = at + 1;
            } else {
                dst.copy_from_slice(&d);
                self.len = at + 2;
            }
            return Ok(());
        }
        let mut buf = [0; 20];
        self.put_long(decimal(n, &mut buf))
    }
    #[inline(always)]
    fn fp(&mut self, view: FpView, k: u8) -> Fmt {
        let (bank, tail, len) = FP_TEXT[view as usize];
        let at = self.len;
        // The bank letter, two digits and the arrangement fit in seven bytes.
        let Some(dst) = self.buf.0.get_mut(at..at + 8) else {
            return self.spill_fp(view, k);
        };
        dst[0] = bank;
        let d = SMALL[usize::from(k % 100)];
        let wide = usize::from(k >= 10);
        dst[1] = d[1 - wide];
        dst[2] = d[1];
        let end = 2 + wide;
        dst[end..end + 4].copy_from_slice(&tail);
        self.len = at + end + usize::from(len);
        Ok(())
    }
}

/// The names of the A64 registers by ID, padded to eight bytes, and their
/// lengths, zero for IDs that are not A64 registers. Built from the same
/// spellings as `reg`; a unit test compares the two for every ID.
const REGISTERS: ([[u8; 8]; 672], [u8; 672]) = {
    let mut names = [[0u8; 8]; 672];
    let mut lens = [0u8; 672];
    let mut id = 0;
    while id < 672 {
        let name = &mut names[id];
        let (bank, k, view) = match id {
            0..=30 => (b'w', id, 0),
            32..=62 => (b'x', id - 32, 0),
            96..=127 => (b'z', id - 96, 0),
            128..=143 => (b'p', id - 128, 0),
            192.. => (FP_TEXT[(id - 192) / 32].0, (id - 192) % 32, (id - 192) / 32),
            _ => (0, 0, 0),
        };
        let fixed: &[u8] = match id {
            31 => b"wzr",
            63 => b"xzr",
            64 => b"sp",
            65 => b"wsp",
            _ => b"",
        };
        let mut len = 0;
        if !fixed.is_empty() {
            while len < fixed.len() {
                name[len] = fixed[len];
                len += 1;
            }
        } else if bank != 0 {
            name[0] = bank;
            len = 1;
            if k >= 10 {
                name[len] = b'0' + (k / 10) as u8;
                len += 1;
            }
            name[len] = b'0' + (k % 10) as u8;
            len += 1;
            if id >= 192 {
                let (_, tail, n) = FP_TEXT[view];
                let mut j = 0;
                while j < n as usize {
                    name[len] = tail[j];
                    len += 1;
                    j += 1;
                }
            }
        }
        lens[id] = len as u8;
        id += 1;
    }
    (names, lens)
};

impl Text<'_> {
    #[cold]
    fn spill_fp(&mut self, view: FpView, k: u8) -> Fmt {
        let (bank, tail, len) = FP_TEXT[view as usize];
        self.byte(bank)?;
        self.digits(k.into())?;
        self.put(core::str::from_utf8(&tail[..usize::from(len)]).map_err(|_| core::fmt::Error)?)
    }
}

impl Out for Text<'_> {
    type Group = Self;
    #[inline(always)]
    fn options(&self) -> &Options {
        &DEFAULTS
    }
    #[inline(always)]
    fn group<F: FnOnce(&mut Self) -> Fmt>(&mut self, _: Role, f: F) -> Fmt {
        f(self)
    }
    #[inline(always)]
    fn operand(&mut self, _: usize) {}
    #[inline(always)]
    fn clear_operand(&mut self) {}
    #[inline(always)]
    fn separator(&mut self, first: bool) -> Fmt {
        if first {
            self.byte(b' ')
        } else {
            self.put(", ")
        }
    }
    fn tag(&mut self, _: Role, value: impl Display) -> Fmt {
        write!(self, "{value}")
    }
    #[inline]
    fn address(&mut self, address: u64, _: ReferenceKind) -> Fmt {
        self.hexadecimal(Role::Address, address)
    }
    #[inline(always)]
    fn register(&mut self, id: u16) -> Option<Fmt> {
        let len = usize::from(*REGISTERS.1.get(usize::from(id))?);
        let at = self.len;
        let dst = self.buf.0.get_mut(at..at + 8).filter(|_| len != 0)?;
        dst.copy_from_slice(&REGISTERS.0[usize::from(id)]);
        self.len = at + len;
        Some(Ok(()))
    }
    #[inline(always)]
    fn register_with(&mut self, id: u16, suffix: &str) -> Option<Fmt> {
        Some(self.register(id)?.and_then(|()| self.put(suffix)))
    }
    #[inline]
    fn decimal(&mut self, _: Role, n: u64) -> Fmt {
        self.digits(n)
    }
    #[inline]
    fn hexadecimal(&mut self, _: Role, n: u64) -> Fmt {
        let count = (67 - (n | 1).leading_zeros() as usize) / 4;
        let at = self.len;
        let Some(dst) = self.buf.0.get_mut(at..at + 2 + count) else {
            let mut buf = [0; 20];
            return self.spill(hexadecimal(n, &mut buf));
        };
        dst[0] = b'0';
        dst[1] = b'x';
        let mut v = n;
        for d in dst[2..].iter_mut().rev() {
            *d = b"0123456789abcdef"[(v & 15) as usize];
            v >>= 4;
        }
        self.len = at + 2 + count;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use varcha_core::printing::SliceWriter;
    impl Piece for SliceWriter<'_> {}

    #[test]
    fn fp_text_follows_the_views() {
        for view in 0..15u16 {
            let (view, _) = crate::fp_register(192 + 32 * view).unwrap();
            for k in [0u8, 7, 9, 10, 31] {
                let mut exp_raw = [0u8; 24];
                let mut expected = SliceWriter::new(&mut exp_raw);
                expected.fp(view, k).unwrap();
                let mut line_raw = [0u8; 24];
                let mut line = SliceWriter::new(&mut line_raw);
                let mut text = Text::new(&mut line);
                text.fp(view, k).unwrap();
                text.finish(Ok(())).unwrap();
                assert_eq!(line.as_str(), expected.as_str(), "{view:?}");
            }
        }
    }

    #[test]
    fn numbers_match_core_fmt() {
        for n in [
            0u64,
            1,
            9,
            10,
            15,
            16,
            99,
            100,
            255,
            4096,
            1 << 32,
            u64::MAX - 1,
            u64::MAX,
        ] {
            let mut buf = [0; 20];
            let mut d_raw = [0u8; 24];
            let mut d = SliceWriter::new(&mut d_raw);
            write!(d, "{n}").unwrap();
            assert_eq!(decimal(n, &mut buf), d.as_str());
            let mut s_raw = [0u8; 24];
            let mut s = SliceWriter::new(&mut s_raw);
            digits(&mut s, n).unwrap();
            assert_eq!(s.as_str(), d.as_str());
            let mut h_raw = [0u8; 24];
            let mut h = SliceWriter::new(&mut h_raw);
            write!(h, "0x{n:x}").unwrap();
            assert_eq!(hexadecimal(n, &mut buf), h.as_str());
        }
    }
}
