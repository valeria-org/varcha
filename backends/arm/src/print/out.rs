//! Direct writes for A64 text. `Printer::begin` selects the default dialect
//! for every target other than x86, so A64 numbers follow only the radix
//! option. Each helper writes the same bytes and reports the same token span
//! as the `Printer` method it replaces, without the `core::fmt` machinery.
use core::fmt::{Result as Fmt, Write};
use varcha_core::printing::{Printer, Radix, ReferenceKind, Role};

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
pub(crate) fn digits(w: &mut dyn Write, n: u64) -> Fmt {
    let mut buf = [0; 20];
    w.write_str(decimal(n, &mut buf))
}

/// As `Printer::tag` with a string.
#[inline]
pub(crate) fn text(o: &mut Printer<'_, '_>, role: Role, s: &str) -> Fmt {
    o.group(role, |w| w.write_str(s))
}

/// As `Printer::tag` with an integer, which is always decimal.
pub(crate) fn index(o: &mut Printer<'_, '_>, role: Role, n: impl Into<u64>) -> Fmt {
    let mut buf = [0; 20];
    text(o, role, decimal(n.into(), &mut buf))
}

/// As `Printer::numeric` in the default dialect.
pub(crate) fn number(o: &mut Printer<'_, '_>, role: Role, n: u64, hex: bool) -> Fmt {
    let mut buf = [0; 20];
    let radix = o.options.radix;
    let s = if radix == Radix::Decimal || radix == Radix::Native && !hex {
        decimal(n, &mut buf)
    } else {
        hexadecimal(n, &mut buf)
    };
    text(o, role, s)
}

pub(crate) fn unsigned(o: &mut Printer<'_, '_>, n: u64) -> Fmt {
    number(o, Role::Immediate, n, false)
}

pub(crate) fn hex(o: &mut Printer<'_, '_>, n: u64) -> Fmt {
    number(o, Role::Immediate, n, true)
}

pub(crate) fn signed(o: &mut Printer<'_, '_>, role: Role, n: i64, hex: bool) -> Fmt {
    if n < 0 {
        text(o, Role::Operator, "-")?;
    }
    number(o, role, n.unsigned_abs(), hex)
}

pub(crate) fn integer(o: &mut Printer<'_, '_>, n: i64) -> Fmt {
    signed(o, Role::Immediate, n, false)
}

/// As `Printer::address`.
pub(crate) fn address(o: &mut Printer<'_, '_>, address: u64, kind: ReferenceKind) -> Fmt {
    match o.resolve(kind, address, None) {
        Some(s) => o.symbol(s),
        None => number(o, Role::Address, address, true),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Buf([u8; 24], usize);
    impl Write for Buf {
        fn write_str(&mut self, s: &str) -> Fmt {
            self.0[self.1..self.1 + s.len()].copy_from_slice(s.as_bytes());
            self.1 += s.len();
            Ok(())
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
            255,
            4096,
            1 << 32,
            u64::MAX - 1,
            u64::MAX,
        ] {
            let mut buf = [0; 20];
            let mut d = Buf([0; 24], 0);
            write!(d, "{n}").unwrap();
            assert_eq!(decimal(n, &mut buf).as_bytes(), &d.0[..d.1]);
            let mut h = Buf([0; 24], 0);
            write!(h, "0x{n:x}").unwrap();
            assert_eq!(hexadecimal(n, &mut buf).as_bytes(), &h.0[..h.1]);
        }
    }
}
