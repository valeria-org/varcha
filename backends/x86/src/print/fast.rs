//! `Syntax::Fast` with its default options on an unprefixed instruction.
//! This is the plain path specialized to those options: no case, padding,
//! resolver or radix choices remain. Every piece of text is a `&'static
//! str` validated at compile time, such as `,rax` or `,qword ptr [`, and
//! goes straight to the writer, so no line buffer needs a UTF-8 check.
use super::names::{COUNT, TABLE};
use super::plain::SIZE_RULES;
use super::view::View;
use super::*;

/// Width of one entry in the compile-time text blobs.
const SLOT: usize = 16;

/// Register names after `prefix`, one per slot.
const fn register_blob(prefix: &[u8]) -> [u8; COUNT * SLOT] {
    let mut blob = [0u8; COUNT * SLOT];
    let mut id = 0;
    while id < COUNT {
        let at = id * SLOT;
        let mut k = 0;
        while k < prefix.len() {
            blob[at + k] = prefix[k];
            k += 1;
        }
        let name = TABLE[id];
        let mut j = 0;
        while j < name.len as usize {
            blob[at + prefix.len() + j] = name.bytes[j];
            j += 1;
        }
        id += 1;
    }
    blob
}

const fn text(piece: &'static [u8]) -> &'static str {
    match core::str::from_utf8(piece) {
        Ok(s) => s,
        Err(_) => panic!("listing pieces are ASCII"),
    }
}

/// The register entries of `blob` as validated strings.
const fn registers(blob: &'static [u8; COUNT * SLOT], prefix: usize) -> [&'static str; COUNT] {
    let mut out = [""; COUNT];
    let mut id = 0;
    while id < COUNT {
        let (_, rest) = blob.as_slice().split_at(id * SLOT);
        let (piece, _) = rest.split_at(prefix + TABLE[id].len as usize);
        out[id] = text(piece);
        id += 1;
    }
    out
}

const NAME_BLOB: [u8; COUNT * SLOT] = register_blob(b"");
const FIRST_BLOB: [u8; COUNT * SLOT] = register_blob(b" ");
const NEXT_BLOB: [u8; COUNT * SLOT] = register_blob(b",");
const PLUS_BLOB: [u8; COUNT * SLOT] = register_blob(b"+");

static NAME: [&str; COUNT] = registers(&NAME_BLOB, 0);
/// A register as the first operand, or after a separator.
static OPERAND: [[&str; COUNT]; 2] = [registers(&FIRST_BLOB, 1), registers(&NEXT_BLOB, 1)];
/// An index register after a base.
static PLUS: [&str; COUNT] = registers(&PLUS_BLOB, 1);

static SCALE: [&str; 10] = ["*0", "*1", "*2", "*3", "*4", "*5", "*6", "*7", "*8", "*9"];

/// Write a short ASCII piece one character at a time. For a `String`
/// each character is an inline store, where `write_str` would call
/// `memcpy`.
#[inline(always)]
fn put<W: Write + ?Sized>(out: &mut W, s: &str) -> fmt::Result {
    for b in s.bytes() {
        // Every piece is ASCII. The mask tells the writer so.
        out.write_char(char::from(b & 0x7f))?;
    }
    Ok(())
}

#[inline(always)]
fn register(table: &[&'static str; COUNT], id: u16) -> &'static str {
    table.get(usize::from(id)).copied().unwrap_or("?")
}

/// A register operand with its separator. IDs outside the table spell `?`.
#[inline(always)]
fn operand_register<W: Write + ?Sized>(out: &mut W, first: bool, id: u16) -> fmt::Result {
    match OPERAND[usize::from(!first)].get(usize::from(id)) {
        Some(s) => put(out, s),
        None => {
            out.write_char(if first { ' ' } else { ',' })?;
            put(out, "?")
        }
    }
}

/// Fast's hexadecimal spelling: upper-case digits, a leading zero before
/// a letter and the suffix `h`. Each digit is one character from a byte
/// table, without the boundary checks of string slices.
#[inline(always)]
fn hex<W: Write + ?Sized>(out: &mut W, n: u64) -> fmt::Result {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let digits = (67 - (n | 1).leading_zeros()) / 4;
    if (n >> ((digits - 1) * 4)) & 15 > 9 {
        out.write_char('0')?;
    }
    for k in (0..digits).rev() {
        out.write_char(char::from(HEX[((n >> (4 * k)) & 15) as usize]))?;
    }
    out.write_char('h')
}

/// Format with the default Fast options, or return `None` without
/// writing anything.
#[inline]
pub(super) fn fast<'a, V: View<'a>, W: Write + ?Sized>(i: &V, out: &mut W) -> Option<fmt::Result> {
    let (key, size, _) = i.eligible()?;
    // A packed record reads each operand twice: once for its kind, then
    // where it is written. Both reads cost less than one materialized array.
    if !i.fast_operands() {
        return None;
    }
    Some(write(i, i.count(), key, size, out))
}

#[inline(always)]
fn write<'a, V: View<'a>, W: Write + ?Sized>(
    i: &V,
    count: usize,
    key: u16,
    size: u16,
    out: &mut W,
) -> fmt::Result {
    put(out, i.mnemonic())?;
    if count > 0 {
        operand(out, i, i.operand(0), true, key, size)?;
    }
    if count > 1 {
        operand(out, i, i.operand(1), false, key, size)?;
    }
    if count > 2 {
        operand(out, i, i.operand(2), false, key, size)?;
    }
    if count > 3 {
        operand(out, i, i.operand(3), false, key, size)?;
    }
    if count > 4 {
        operand(out, i, i.operand(4), false, key, size)?;
    }
    Ok(())
}

#[inline(always)]
fn operand<'a, V: View<'a>, W: Write + ?Sized>(
    out: &mut W,
    i: &V,
    a: Operand<'a>,
    first: bool,
    key: u16,
    size: u16,
) -> fmt::Result {
    match a {
        Operand::Reg(id) => operand_register(out, first, id),
        Operand::Mem(m) => memory(out, i, key, m, first),
        Operand::Imm(v) | Operand::Target(v) => {
            out.write_char(if first { ' ' } else { ',' })?;
            hex(out, v)
        }
        Operand::Signed(v) => {
            out.write_char(if first { ' ' } else { ',' })?;
            if (1..=64).contains(&size) {
                hex(out, v as u64 & (u64::MAX >> (64 - size)))
            } else {
                if v < 0 {
                    out.write_char('-')?;
                }
                hex(out, v.unsigned_abs())
            }
        }
        _ => out.write_char('?'),
    }
}

#[inline]
fn memory<'a, V: View<'a>, W: Write + ?Sized>(
    out: &mut W,
    i: &V,
    key: u16,
    m: Memory,
    first: bool,
) -> fmt::Result {
    out.write_char(if first { ' ' } else { ',' })?;
    // Each keyword is a literal, which a `String` copies in fixed-size
    // pieces instead of a character at a time.
    if m.width != 0 && size_shown(i, key, &m) {
        out.write_str(match m.width {
            8 => "byte ptr [",
            16 => "word ptr [",
            32 => "dword ptr [",
            48 => "fword ptr [",
            64 => "qword ptr [",
            80 => "tbyte ptr [",
            128 => "xmmword ptr [",
            256 => "ymmword ptr [",
            512 => "zmmword ptr [",
            _ => "? ptr [",
        })?;
    } else {
        out.write_char('[')?;
    }
    if let Some(target) = m.target {
        // Fast lists the absolute address of a PC-relative operand.
        hex(out, target)?;
        return out.write_char(']');
    }
    let term = m.base != 0 || m.index != 0;
    if m.base != 0 {
        put(out, register(&NAME, m.base))?;
    }
    if m.index != 0 {
        if m.base != 0 {
            match PLUS.get(usize::from(m.index)) {
                Some(s) => put(out, s)?,
                None => put(out, "+?")?,
            }
        } else {
            put(out, register(&NAME, m.index))?;
        }
        if m.scale > 1 || m.base == 0 {
            put(out, SCALE[usize::from(m.scale.max(1)) % 10])?;
        }
    }
    let d = m.displacement;
    if d != 0 || !term {
        if term {
            out.write_char(if d < 0 { '-' } else { '+' })?;
        } else if d < 0 {
            out.write_char('-')?;
        }
        hex(out, d.unsigned_abs())?;
    }
    out.write_char(']')
}

/// `show_size` under the default Fast options.
#[inline]
fn size_shown<'a, V: View<'a>>(i: &V, key: u16, m: &Memory) -> bool {
    i.fast_width(key) && !(SIZE_RULES.has(key) && size_shown_rule(i, key, m))
}

#[inline(never)]
fn size_shown_rule<'a, V: View<'a>>(i: &V, key: u16, m: &Memory) -> bool {
    let c = Ctx {
        f: &DEFAULTS[5],
        syntax: Syntax::Fast,
        gas: false,
        fast: true,
        masm: false,
        nasm: false,
        key,
        group: ((i.code() >> 10) & 15) as u8,
        size: code_width(i.code()),
    };
    size_hidden(i, &c, m)
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::string::String;

    fn hex_text(n: u64) -> String {
        let mut s = String::new();
        hex(&mut s, n).unwrap();
        s
    }

    #[test]
    fn numbers() {
        for (n, text) in [
            (0, "0h"),
            (9, "9h"),
            (10, "0Ah"),
            (0x10, "10h"),
            (0xa0, "0A0h"),
            (0x123, "123h"),
            (0xabc, "0ABCh"),
            (0x1_4000_1005, "140001005h"),
            (u64::MAX, "0FFFFFFFFFFFFFFFFh"),
        ] {
            assert_eq!(hex_text(n), text);
        }
    }

    #[test]
    fn tables() {
        assert_eq!(NAME[97], "rax");
        assert_eq!(OPERAND[0][97], " rax");
        assert_eq!(OPERAND[1][128], ",r31");
        assert_eq!(PLUS[105], "+r8");
    }
}
