//! Listing sinks. `Text` collects plain bytes in a fixed buffer and writes
//! them once. `Tokens` forwards every token to a shared `Printer` so its
//! spans, operand slots and resolver behave exactly as before.
use super::names::Name;
use core::fmt::{self, Write};
use varcha_core::printing::{Printer, ReferenceKind, Role, Symbol};

/// Roles whose text is converted to upper case.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Case(u32);
impl Case {
    pub const fn with(self, role: Role, on: bool) -> Self {
        if on {
            Self(self.0 | 1 << role as u32)
        } else {
            self
        }
    }
    #[inline]
    pub const fn has(self, role: Role) -> bool {
        self.0 & 1 << role as u32 != 0
    }
}

/// A sink for one listing. Writes never fail individually. A failure of
/// the destination is remembered and reported by `finish`.
pub(super) trait Out<'s> {
    /// Start a token of one role. Tokens never nest.
    fn open(&mut self, role: Role);
    fn close(&mut self);
    /// Untagged syntax: punctuation, spaces and dialect keywords.
    fn raw(&mut self, s: &str);
    fn byte(&mut self, b: u8);
    /// A keyword such as `ptr` or `far` in untagged syntax.
    fn keyword(&mut self, s: &str);
    fn name(&mut self, n: &Name);
    /// Hexadecimal digits of `n` without leading zeros.
    fn hex(&mut self, n: u64, upper: bool) {
        let mut buf = [0u8; 16];
        let at = hex_digits(&mut buf, n, upper);
        match core::str::from_utf8(&buf[at..]) {
            Ok(s) => self.raw(s),
            Err(_) => self.fail(),
        }
    }
    fn operand(&mut self, index: usize);
    fn clear_operand(&mut self);
    fn resolve(&mut self, kind: ReferenceKind, address: u64) -> Option<Symbol<'s>>;
    /// Bytes written for the current instruction.
    fn column(&self) -> usize;
    fn fail(&mut self);

    #[inline]
    fn token(&mut self, role: Role, s: &str) {
        self.open(role);
        self.raw(s);
        self.close();
    }
}

/// Write digits right-aligned into `buf` and return the first index.
#[inline]
pub(super) fn hex_digits(buf: &mut [u8; 16], n: u64, upper: bool) -> usize {
    let table = if upper {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    let count = (67 - (n | 1).leading_zeros() as usize) / 4;
    let mut v = n;
    for d in buf[16 - count..].iter_mut().rev() {
        *d = table[(v & 15) as usize];
        v >>= 4;
    }
    16 - count
}

const CAP: usize = 128;
/// Short listings are checked as one aligned block of this size.
const WINDOW: usize = 64;

/// The line buffer, aligned so the UTF-8 check takes whole words.
#[repr(C, align(16))]
struct Block([u8; CAP]);

/// Plain text with no spans and no resolver. The buffer is flushed early
/// only when a listing exceeds its capacity.
pub(super) struct Text<'w> {
    buf: Block,
    len: usize,
    done: usize,
    out: &'w mut dyn Write,
    case: Case,
    upper: bool,
    failed: bool,
}

impl<'w> Text<'w> {
    #[inline]
    pub fn new(out: &'w mut dyn Write, case: Case) -> Self {
        Self {
            buf: Block([0; CAP]),
            len: 0,
            done: 0,
            out,
            case,
            upper: false,
            failed: false,
        }
    }
    #[cold]
    fn spill(&mut self, s: &[u8]) {
        self.flush();
        if s.len() <= CAP {
            self.put(s);
        } else if let Ok(text) = core::str::from_utf8(s) {
            // Only reachable with option strings or symbols longer than
            // the buffer. Case conversion keeps the UTF-8 boundaries.
            let mut start = 0;
            for (n, c) in text.char_indices() {
                if self.upper && c.is_ascii_lowercase() {
                    self.write(&text[start..n]);
                    self.write(c.to_ascii_uppercase().encode_utf8(&mut [0; 4]));
                    start = n + 1;
                }
            }
            self.write(&text[start..]);
        } else {
            self.failed = true;
        }
    }
    fn write(&mut self, s: &str) {
        self.done += s.len();
        if !s.is_empty() && self.out.write_str(s).is_err() {
            self.failed = true;
        }
    }
    fn flush(&mut self) {
        let len = core::mem::take(&mut self.len);
        // The UTF-8 check costs about as much as a short listing. A fixed,
        // aligned window keeps it short: bytes after the listing are zero,
        // or text of an earlier part when a long listing was split.
        if len <= WINDOW
            && let Ok(block) = core::str::from_utf8(&self.buf.0[..WINDOW])
            && let Some(s) = block.get(..len)
        {
            self.done += len;
            if !s.is_empty() && self.out.write_str(s).is_err() {
                self.failed = true;
            }
            return;
        }
        match core::str::from_utf8(&self.buf.0[..len]) {
            Ok(s) => {
                self.done += len;
                if !s.is_empty() && self.out.write_str(s).is_err() {
                    self.failed = true;
                }
            }
            Err(_) => self.failed = true,
        }
    }
    #[inline(always)]
    fn put(&mut self, s: &[u8]) {
        let n = s.len();
        let at = self.len;
        // Short pieces use two overlapping fixed-size copies instead of a
        // call to memcpy.
        if n <= 16
            && let Some(dst) = self.buf.0.get_mut(at..at + 16)
        {
            if n >= 8 {
                let head: [u8; 8] = s[..8].try_into().unwrap_or_default();
                let tail: [u8; 8] = s[n - 8..].try_into().unwrap_or_default();
                dst[n - 8..n].copy_from_slice(&tail);
                dst[..8].copy_from_slice(&head);
            } else if n >= 4 {
                let head: [u8; 4] = s[..4].try_into().unwrap_or_default();
                let tail: [u8; 4] = s[n - 4..].try_into().unwrap_or_default();
                dst[n - 4..n].copy_from_slice(&tail);
                dst[..4].copy_from_slice(&head);
            } else {
                for (d, b) in dst.iter_mut().zip(s) {
                    *d = *b;
                }
            }
            if self.upper {
                dst[..n].make_ascii_uppercase();
            }
            self.len = at + n;
            return;
        }
        self.put_long(s)
    }
    #[inline(never)]
    fn put_long(&mut self, s: &[u8]) {
        let end = self.len + s.len();
        let Some(dst) = self.buf.0.get_mut(self.len..end) else {
            return self.spill(s);
        };
        dst.copy_from_slice(s);
        if self.upper {
            dst.make_ascii_uppercase();
        }
        self.len = end;
    }
    pub fn finish(&mut self) -> fmt::Result {
        self.flush();
        if self.failed { Err(fmt::Error) } else { Ok(()) }
    }
}

impl<'s> Out<'s> for Text<'_> {
    #[inline(always)]
    fn open(&mut self, role: Role) {
        self.upper = self.case.has(role);
    }
    #[inline(always)]
    fn close(&mut self) {
        self.upper = false;
    }
    #[inline(always)]
    fn raw(&mut self, s: &str) {
        self.put(s.as_bytes());
    }
    #[inline(always)]
    fn byte(&mut self, b: u8) {
        if let Some(dst) = self.buf.0.get_mut(self.len) {
            *dst = if self.upper {
                b.to_ascii_uppercase()
            } else {
                b
            };
            self.len += 1;
        } else {
            self.spill(&[b]);
        }
    }
    #[inline]
    fn keyword(&mut self, s: &str) {
        self.upper = self.case.has(Role::Keyword);
        self.put(s.as_bytes());
        self.upper = false;
    }
    #[inline(always)]
    fn name(&mut self, n: &Name) {
        let Some(dst) = self.buf.0.get_mut(self.len..self.len + 8) else {
            return self.spill(n.text());
        };
        dst.copy_from_slice(&n.bytes);
        if self.upper {
            dst.make_ascii_uppercase();
        }
        self.len += usize::from(n.len);
    }
    #[inline]
    fn hex(&mut self, n: u64, upper: bool) {
        let count = (67 - (n | 1).leading_zeros() as usize) / 4;
        let at = self.len;
        let Some(dst) = self.buf.0.get_mut(at..at + count) else {
            let mut buf = [0u8; 16];
            let first = hex_digits(&mut buf, n, upper);
            return self.spill(&buf[first..]);
        };
        let table = if upper {
            b"0123456789ABCDEF"
        } else {
            b"0123456789abcdef"
        };
        let mut v = n;
        for d in dst.iter_mut().rev() {
            *d = table[(v & 15) as usize];
            v >>= 4;
        }
        self.len = at + count;
    }
    #[inline]
    fn operand(&mut self, _: usize) {}
    #[inline]
    fn clear_operand(&mut self) {}
    #[inline]
    fn resolve(&mut self, _: ReferenceKind, _: u64) -> Option<Symbol<'s>> {
        None
    }
    #[inline]
    fn column(&self) -> usize {
        self.done + self.len
    }
    fn fail(&mut self) {
        self.failed = true;
    }
}

const GROUP: usize = 128;

/// Forward to a `Printer`. A token is buffered until it closes so the
/// printer reports it as one span with the original role.
pub(super) struct Tokens<'p, 'a, 's> {
    printer: &'p mut Printer<'a, 's>,
    role: Option<Role>,
    group: [u8; GROUP],
    len: usize,
    written: usize,
    case: Case,
    failed: bool,
}

impl<'p, 'a, 's> Tokens<'p, 'a, 's> {
    pub fn new(printer: &'p mut Printer<'a, 's>, case: Case) -> Self {
        Self {
            printer,
            role: None,
            group: [0; GROUP],
            len: 0,
            written: 0,
            case,
            failed: false,
        }
    }
    fn emit(&mut self) {
        let len = core::mem::take(&mut self.len);
        let (Some(role), Ok(text)) = (self.role, core::str::from_utf8(&self.group[..len])) else {
            self.failed = true;
            return;
        };
        if len != 0 && self.printer.group(role, |w| w.write_str(text)).is_err() {
            self.failed = true;
        }
    }
    fn send(&mut self, s: &str) {
        self.written += s.len();
        if self.failed || s.is_empty() {
            return;
        }
        if self.role.is_some() {
            let s = s.as_bytes();
            if self.len + s.len() > GROUP {
                self.emit();
            }
            if s.len() > GROUP {
                // Overlong option strings become consecutive spans.
                let role = self.role.unwrap_or(Role::Keyword);
                if self
                    .printer
                    .group(role, |w| {
                        w.write_str(core::str::from_utf8(s).map_err(|_| fmt::Error)?)
                    })
                    .is_err()
                {
                    self.failed = true;
                }
                return;
            }
            self.group[self.len..self.len + s.len()].copy_from_slice(s);
            if self.role.is_some_and(|r| self.case.has(r)) {
                self.group[self.len..self.len + s.len()].make_ascii_uppercase();
            }
            self.len += s.len();
        } else if self.printer.write_str(s).is_err() {
            self.failed = true;
        }
    }
    pub fn finish(self) -> fmt::Result {
        if self.failed { Err(fmt::Error) } else { Ok(()) }
    }
}

impl<'s> Out<'s> for Tokens<'_, '_, 's> {
    fn open(&mut self, role: Role) {
        self.role = Some(role);
        self.len = 0;
    }
    fn close(&mut self) {
        if !self.failed {
            self.emit();
        }
        self.role = None;
    }
    fn raw(&mut self, s: &str) {
        self.send(s);
    }
    fn byte(&mut self, b: u8) {
        let buf = [b];
        match core::str::from_utf8(&buf) {
            Ok(s) => self.send(s),
            Err(_) => self.failed = true,
        }
    }
    fn keyword(&mut self, s: &str) {
        if self.case.has(Role::Keyword) {
            let mut buf = [0u8; 32];
            if let Some(dst) = buf.get_mut(..s.len()) {
                dst.copy_from_slice(s.as_bytes());
                dst.make_ascii_uppercase();
                if let Ok(t) = core::str::from_utf8(dst) {
                    return self.send(t);
                }
            }
        }
        self.send(s);
    }
    fn name(&mut self, n: &Name) {
        match core::str::from_utf8(n.text()) {
            Ok(s) => self.send(s),
            Err(_) => self.failed = true,
        }
    }
    fn operand(&mut self, index: usize) {
        self.printer.operand(index);
    }
    fn clear_operand(&mut self) {
        self.printer.clear_operand();
    }
    fn resolve(&mut self, kind: ReferenceKind, address: u64) -> Option<Symbol<'s>> {
        self.printer.resolve(kind, address, None)
    }
    fn column(&self) -> usize {
        self.written
    }
    fn fail(&mut self) {
        self.failed = true;
    }
}

/// A sink that forwards to another. The listings with an operand options
/// provider write through it, so their generic functions are compiled
/// apart from those of the default listings.
pub(super) struct Scoped<O>(pub O);

impl<'s, O: Out<'s>> Out<'s> for Scoped<O> {
    #[inline(always)]
    fn open(&mut self, role: Role) {
        self.0.open(role)
    }
    #[inline(always)]
    fn close(&mut self) {
        self.0.close()
    }
    #[inline(always)]
    fn raw(&mut self, s: &str) {
        self.0.raw(s)
    }
    #[inline(always)]
    fn byte(&mut self, b: u8) {
        self.0.byte(b)
    }
    #[inline(always)]
    fn keyword(&mut self, s: &str) {
        self.0.keyword(s)
    }
    #[inline(always)]
    fn name(&mut self, n: &Name) {
        self.0.name(n)
    }
    #[inline(always)]
    fn hex(&mut self, n: u64, upper: bool) {
        self.0.hex(n, upper)
    }
    #[inline(always)]
    fn operand(&mut self, index: usize) {
        self.0.operand(index)
    }
    #[inline(always)]
    fn clear_operand(&mut self) {
        self.0.clear_operand()
    }
    #[inline(always)]
    fn resolve(&mut self, kind: ReferenceKind, address: u64) -> Option<Symbol<'s>> {
        self.0.resolve(kind, address)
    }
    #[inline(always)]
    fn column(&self) -> usize {
        self.0.column()
    }
    #[inline(always)]
    fn fail(&mut self) {
        self.0.fail()
    }
    #[inline(always)]
    fn token(&mut self, role: Role, s: &str) {
        self.0.token(role, s)
    }
}
