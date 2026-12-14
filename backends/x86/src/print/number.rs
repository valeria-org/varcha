//! Integer spelling without `core::fmt`. Digits are produced right to left
//! into a stack buffer and written as one token.
use super::options::{Affixes, FormatOptions, NumberBase};
use super::out::Out;
use varcha_core::printing::Role;

const LOWER: &[u8; 16] = b"0123456789abcdef";
const UPPER: &[u8; 16] = b"0123456789ABCDEF";

/// Room for 64 binary digits, one separator byte per digit and the affixes
/// in the common case. Longer separators and affixes take a slower path.
const ROOM: usize = 160;

struct Digits {
    buf: [u8; ROOM],
    start: usize,
}

impl Digits {
    fn new() -> Self {
        Self {
            buf: [0; ROOM],
            start: ROOM,
        }
    }
    #[inline]
    fn push(&mut self, b: u8) {
        self.start -= 1;
        self.buf[self.start] = b;
    }
    fn text(&self) -> &[u8] {
        &self.buf[self.start..]
    }
}

/// Write `n` in the given base with at least `min` digits. `group` and
/// `sep` insert separators counted from the least significant digit.
fn digits(
    n: u64,
    base: NumberBase,
    upper: bool,
    min: u32,
    group: u32,
    sep: &[u8],
) -> Option<Digits> {
    let mut d = Digits::new();
    let (shift, mask) = match base {
        NumberBase::Hexadecimal => (4, 15),
        NumberBase::Octal => (3, 7),
        NumberBase::Binary => (1, 1),
        NumberBase::Decimal => (0, 0),
    };
    let table = if upper { UPPER } else { LOWER };
    let grouped = group != 0 && !sep.is_empty();
    let mut value = n;
    let mut count = 0u32;
    loop {
        if grouped && count != 0 && count.is_multiple_of(group) {
            if d.start < sep.len() + 1 {
                return None;
            }
            for &b in sep.iter().rev() {
                d.push(b);
            }
        }
        if d.start == 0 {
            return None;
        }
        if shift == 0 {
            d.push(b'0' + (value % 10) as u8);
            value /= 10;
        } else {
            d.push(table[(value & mask) as usize]);
            value >>= shift;
        }
        count += 1;
        if value == 0 && count >= min {
            break;
        }
    }
    Some(d)
}

/// The plain fast path: hexadecimal without separators or padding.
#[inline]
fn hex_plain<'s, O: Out<'s>>(out: &mut O, role: Role, n: u64, f: &FormatOptions<'_>) {
    out.open(role);
    if !f.hex.prefix.is_empty() {
        out.raw(f.hex.prefix);
    } else if f.add_leading_zero_to_hex_numbers {
        let top = (63 - (n | 1).leading_zeros()) & !3;
        if (n >> top) & 15 > 9 {
            out.byte(b'0');
        }
    }
    out.hex(n, f.uppercase_hex);
    match f.hex.suffix.as_bytes() {
        [] => {}
        [b] => out.byte(*b),
        _ => out.raw(f.hex.suffix),
    }
    out.close();
}

#[inline]
fn small<'s, O: Out<'s>>(out: &mut O, role: Role, n: u64, f: &FormatOptions<'_>) {
    const DIGITS: [&str; 10] = ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9"];
    out.open(role);
    out.raw(f.decimal.prefix);
    out.raw(DIGITS[n as usize]);
    out.raw(f.decimal.suffix);
    out.close();
}

fn affixes<'a>(f: &FormatOptions<'a>, base: NumberBase) -> Affixes<'a> {
    match base {
        NumberBase::Hexadecimal => f.hex,
        NumberBase::Decimal => f.decimal,
        NumberBase::Octal => f.octal,
        NumberBase::Binary => f.binary,
    }
}

#[inline(never)]
fn general<'s, O: Out<'s>>(
    out: &mut O,
    role: Role,
    n: u64,
    base: NumberBase,
    bits: u32,
    f: &FormatOptions<'_>,
) {
    let a = affixes(f, base);
    let min = match base {
        NumberBase::Hexadecimal => bits.div_ceil(4),
        NumberBase::Octal => bits.div_ceil(3),
        NumberBase::Binary => bits,
        NumberBase::Decimal => 0,
    }
    .max(1);
    let Some(mut d) = digits(
        n,
        base,
        f.uppercase_hex,
        min,
        u32::from(a.group),
        f.digit_separator.as_bytes(),
    ) else {
        return out.fail();
    };
    let mut prefix = a.prefix;
    match base {
        // A C-style octal prefix is itself the leading zero.
        NumberBase::Octal if a.prefix == "0" => {
            prefix = "";
            if d.text().first() != Some(&b'0') {
                d.push(b'0');
            }
        }
        NumberBase::Hexadecimal
            if a.prefix.is_empty()
                && f.add_leading_zero_to_hex_numbers
                && d.text().first().is_some_and(|c| *c > b'9') =>
        {
            d.push(b'0');
        }
        _ => {}
    }
    out.open(role);
    out.raw(prefix);
    match core::str::from_utf8(d.text()) {
        Ok(s) => out.raw(s),
        Err(_) => out.fail(),
    }
    out.raw(a.suffix);
    out.close();
}

/// How a number is padded when leading zeros are selected.
#[derive(Clone, Copy)]
pub(super) enum Pad {
    None,
    /// An immediate of this many bits, under `leading_zeros`.
    Immediate(u32),
    /// A displacement field, under `displacement_leading_zeros`.
    Displacement(u32),
    /// A branch target at the address width, under `branch_leading_zeros`.
    Branch(u32),
}

/// One unsigned number with the selected base and affixes.
#[inline]
pub(super) fn number<'s, O: Out<'s>>(
    out: &mut O,
    f: &FormatOptions<'_>,
    role: Role,
    n: u64,
    pad: Pad,
) {
    let bits = match pad {
        Pad::Immediate(b) if f.leading_zeros => b,
        Pad::Displacement(b) if f.displacement_leading_zeros => b,
        Pad::Branch(b) if f.branch_leading_zeros => b,
        _ => 0,
    };
    match f.number_base {
        NumberBase::Hexadecimal if f.small_hex_numbers_in_decimal && n <= 9 => {
            small(out, role, n, f)
        }
        NumberBase::Hexadecimal if bits == 0 && f.digit_separator.is_empty() => {
            hex_plain(out, role, n, f)
        }
        base => general(out, role, n, base, bits, f),
    }
}

/// A symbol addend. Varcha spells it in decimal unless a radix is selected.
pub(super) fn addend<'s, O: Out<'s>>(out: &mut O, f: &FormatOptions<'_>, n: u64) {
    if f.decimal_symbol_addends && f.number_base == NumberBase::Hexadecimal {
        general(out, Role::Displacement, n, NumberBase::Decimal, 0, f)
    } else {
        number(out, f, Role::Displacement, n, Pad::None)
    }
}

/// A plain decimal token such as a scale or register number.
#[inline]
pub(super) fn decimal<'s, O: Out<'s>>(out: &mut O, role: Role, n: u64) {
    out.open(role);
    decimal_raw(out, n);
    out.close();
}

/// Decimal digits inside the current token.
#[inline]
pub(super) fn decimal_raw<'s, O: Out<'s>>(out: &mut O, n: u64) {
    if n < 10 {
        return out.byte(b'0' + n as u8);
    }
    let Some(d) = digits(n, NumberBase::Decimal, false, 1, 0, b"") else {
        return out.fail();
    };
    match core::str::from_utf8(d.text()) {
        Ok(s) => out.raw(s),
        Err(_) => out.fail(),
    }
}
