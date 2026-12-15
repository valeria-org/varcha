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
    if let Some(kinds) = i.kinds() {
        return shaped(i, kinds, key, size, out);
    }
    // A packed record reads each operand twice: once for its kind, then
    // where it is written. Both reads cost less than one materialized array.
    if !i.fast_operands() {
        return None;
    }
    Some(write(i, i.count(), key, size, out))
}

/// As [fast] into the bytes of `out`, which must hold [LINE] bytes, for a
/// packed record of a shape that [shaped] lists: the length of the text.
/// Returns `None` without a meaningful write for any other record.
#[inline]
pub(super) fn fast_bytes<'a, V: View<'a>>(i: &V, out: &mut [u8]) -> Option<usize> {
    let (key, size, _) = i.eligible()?;
    shaped_bytes(i, i.kinds()?, key, size, out.get_mut(..LINE)?)
}

/// Operand kinds of a packed record, as `Inst::kinds` holds them.
const R: u32 = 1;
const I: u32 = 2;
const S: u32 = 3;
const T: u32 = 4;
const M: u32 = 5;
/// The kinds of two operands: the first in the low field.
const RR: u32 = R | R << 3;
const RI: u32 = R | I << 3;
const RS: u32 = R | S << 3;
const RM: u32 = R | M << 3;
const MR: u32 = M | R << 3;
const MI: u32 = M | I << 3;
const MS: u32 = M | S << 3;

/// A packed record by its operand kinds. One dispatch on all five kinds
/// selects the writers of the shapes that compiled code uses most, where
/// [write] branches on the operand count and on each operand's kind. Any
/// other shape takes [write], so both give the same text. Register
/// operands fill the register slots in order, and a memory operand's base
/// and index take slots of their own.
#[inline(always)]
fn shaped<'a, V: View<'a>, W: Write + ?Sized>(
    i: &V,
    kinds: u32,
    key: u16,
    size: u16,
    out: &mut W,
) -> Option<fmt::Result> {
    const SHAPES: u64 = 1 << 0
        | 1 << R
        | 1 << T
        | 1 << M
        | 1 << RR
        | 1 << RI
        | 1 << RS
        | 1 << RM
        | 1 << MR
        | 1 << MI
        | 1 << MS;
    if kinds >= 64 || SHAPES & 1 << kinds == 0 {
        if !i.fast_operands() {
            return None;
        }
        return Some(write(i, i.count(), key, size, out));
    }
    // Each shape writes the mnemonic itself, so that the length of each
    // copy of its loop varies less than over all shapes.
    let m = i.mnemonic();
    let text = |out: &mut W| -> fmt::Result {
        let reg = |out: &mut W, slot, first| operand_register(out, first, i.register(slot));
        let mem = |out: &mut W, first| memory(out, i, key, i.memory(), first);
        let imm = |out: &mut W| {
            out.write_char(',')?;
            hex(out, i.immediate())
        };
        let signed = |out: &mut W| {
            out.write_char(',')?;
            signed(out, i.immediate() as i64, size)
        };
        match kinds {
            R => {
                put(out, m)?;
                reg(out, 0, true)
            }
            T => {
                put(out, m)?;
                out.write_char(' ')?;
                hex(out, i.target())
            }
            M => {
                put(out, m)?;
                mem(out, true)
            }
            RR => {
                put(out, m)?;
                reg(out, 0, true)?;
                reg(out, 1, false)
            }
            RI => {
                put(out, m)?;
                reg(out, 0, true)?;
                imm(out)
            }
            RS => {
                put(out, m)?;
                reg(out, 0, true)?;
                signed(out)
            }
            RM => {
                put(out, m)?;
                reg(out, 0, true)?;
                mem(out, false)
            }
            MR => {
                put(out, m)?;
                mem(out, true)?;
                reg(out, 0, false)
            }
            MI => {
                put(out, m)?;
                mem(out, true)?;
                imm(out)
            }
            MS => {
                put(out, m)?;
                mem(out, true)?;
                signed(out)
            }
            _ => put(out, m),
        }
    };
    Some(text(out))
}

/// As [shaped], into the bytes of `out`, which must hold [LINE] bytes, or
/// `None` for another shape. The pieces of [Line] give the text of the
/// writers of [shaped].
///
/// A shape builds its line with fixed-size moves, so that no piece
/// branches on its length.
#[inline(always)]
fn shaped_bytes<'a, V: View<'a>>(
    i: &V,
    kinds: u32,
    key: u16,
    size: u16,
    out: &mut [u8],
) -> Option<usize> {
    const SHAPES: u64 = 1 << 0
        | 1 << R
        | 1 << T
        | 1 << M
        | 1 << RR
        | 1 << RI
        | 1 << RS
        | 1 << RM
        | 1 << MR
        | 1 << MI
        | 1 << MS;
    let padded = i.padded();
    if kinds >= 64 || SHAPES & 1 << kinds == 0 || padded.is_none() {
        return None;
    }
    let mut line = Line::new(out);
    line.mnemonic(i.mnemonic().len(), padded.unwrap_or_default());
    let reg = |line: &mut Line<'_>, slot, separator| line.register(separator, i.register(slot));
    let mem = |line: &mut Line<'_>, separator| {
        let m = i.memory();
        line.memory(separator, m.width != 0 && size_shown(i, key, &m), m)
    };
    let imm = |line: &mut Line<'_>| {
        line.byte(b',');
        line.hex(i.immediate())
    };
    let signed = |line: &mut Line<'_>| {
        line.byte(b',');
        line.signed(i.immediate() as i64, size)
    };
    match kinds {
        R => reg(&mut line, 0, b' '),
        T => {
            line.byte(b' ');
            line.hex(i.target())
        }
        M => mem(&mut line, b' '),
        RR => {
            reg(&mut line, 0, b' ');
            reg(&mut line, 1, b',')
        }
        RI => {
            reg(&mut line, 0, b' ');
            imm(&mut line)
        }
        RS => {
            reg(&mut line, 0, b' ');
            signed(&mut line)
        }
        RM => {
            reg(&mut line, 0, b' ');
            mem(&mut line, b',')
        }
        MR => {
            mem(&mut line, b' ');
            reg(&mut line, 0, b',')
        }
        MI => {
            mem(&mut line, b' ');
            imm(&mut line)
        }
        MS => {
            mem(&mut line, b' ');
            signed(&mut line)
        }
        _ => (),
    }
    // No line of these shapes is this long for a buffer of LINE bytes.
    (!line.full).then_some(line.len)
}

/// Room for the longest line of a shape, about 85 bytes, and for the
/// widest move past its end. [Line] writes bytes past the end of the
/// line, which later pieces overwrite or which lie after the text.
pub(super) const LINE: usize = 128;

/// A Fast line in a byte buffer. Every piece is one or two fixed-size
/// moves of ASCII from a table or a register, and the line advances by the
/// piece's length, so that no piece branches on its length. A line never
/// needs a UTF-8 check: every piece is ASCII.
struct Line<'b> {
    buf: &'b mut [u8],
    len: usize,
    /// A piece found no room, which no shape's line needs.
    full: bool,
}

/// The keyword and bracket of a memory operand by width in bytes, padded
/// to sixteen, with its length. Other widths read `? ptr [`.
const KEYWORDS: [([u8; 16], u8); 66] = {
    const fn entry(text: &[u8]) -> ([u8; 16], u8) {
        let mut padded = [0; 16];
        let mut k = 0;
        while k < text.len() {
            padded[k] = text[k];
            k += 1;
        }
        (padded, text.len() as u8)
    }
    let mut t = [entry(b"? ptr ["); 66];
    t[1] = entry(b"byte ptr [");
    t[2] = entry(b"word ptr [");
    t[4] = entry(b"dword ptr [");
    t[6] = entry(b"fword ptr [");
    t[8] = entry(b"qword ptr [");
    t[10] = entry(b"tbyte ptr [");
    t[16] = entry(b"xmmword ptr [");
    t[32] = entry(b"ymmword ptr [");
    t[64] = entry(b"zmmword ptr [");
    t
};

/// Sixteen upper-case hexadecimal digits of `n`, most significant first,
/// computed eight digits at a time in a register.
#[inline(always)]
fn digits16(n: u64) -> [u8; 16] {
    let half = |x: u64| -> [u8; 8] {
        // Spread the eight nibbles of `x` into the bytes, the least
        // significant nibble in the lowest byte.
        let x = (x | x << 16) & 0x0000_ffff_0000_ffff;
        let x = (x | x << 8) & 0x00ff_00ff_00ff_00ff;
        let x = (x | x << 4) & 0x0f0f_0f0f_0f0f_0f0f;
        // Digits from 10 take seven more to reach `A`.
        let letters = (x + 0x0606_0606_0606_0606) >> 4 & 0x0101_0101_0101_0101;
        (x + 0x3030_3030_3030_3030 + letters * 7).to_be_bytes()
    };
    let (high, low) = (half(n >> 32), half(n & 0xffff_ffff));
    let mut text = [0; 16];
    text[..8].copy_from_slice(&high);
    text[8..].copy_from_slice(&low);
    text
}

impl<'b> Line<'b> {
    #[inline(always)]
    fn new(buf: &'b mut [u8]) -> Self {
        Self {
            buf,
            len: 0,
            full: false,
        }
    }

    /// The `N` bytes from the end of the line, if the buffer holds them.
    #[inline(always)]
    fn room<const N: usize>(&mut self) -> Option<&mut [u8; N]> {
        let room = self
            .buf
            .get_mut(self.len..)
            .and_then(<[u8]>::first_chunk_mut::<N>);
        self.full |= room.is_none();
        room
    }

    #[inline(always)]
    fn byte(&mut self, b: u8) {
        if let Some(dst) = self.room::<1>() {
            dst[0] = b;
            self.len += 1;
        }
    }

    /// The `len` bytes of a padded name.
    #[inline(always)]
    fn mnemonic(&mut self, len: usize, padded: [u8; 16]) {
        if let Some(dst) = self.room::<16>() {
            *dst = padded;
            self.len += len;
        }
    }

    /// `separator` and register `id`, as `operand_register` writes them.
    #[inline(always)]
    fn register(&mut self, separator: u8, id: u16) {
        let name = super::names::register(id);
        if let Some(dst) = self.room::<9>() {
            dst[0] = separator;
            dst[1..].copy_from_slice(&name.bytes);
            self.len += 1 + usize::from(name.len);
        }
    }

    /// As [hex]: a zero before a leading letter, the digits and `h`.
    #[inline(always)]
    fn hex(&mut self, n: u64) {
        let digits = ((67 - (n | 1).leading_zeros()) / 4) as usize;
        let lead = usize::from((n >> ((digits - 1) * 4)) & 15 > 9);
        // The digits shifted to the front of all sixteen.
        let text = digits16(n << ((16 - digits) * 4));
        if let Some(dst) = self.room::<18>() {
            dst[0] = b'0';
            if let Some(body) = dst[lead..].first_chunk_mut::<16>() {
                *body = text;
            }
            dst[lead + digits] = b'h';
            self.len += lead + digits + 1;
        }
    }

    /// As [signed].
    #[inline(always)]
    fn signed(&mut self, v: i64, size: u16) {
        if (1..=64).contains(&size) {
            self.hex(v as u64 & (u64::MAX >> (64 - size)))
        } else {
            if v < 0 {
                self.byte(b'-');
            }
            self.hex(v.unsigned_abs())
        }
    }

    /// As [memory] with `shown` for `size_shown`. Each part is written,
    /// and the line advances past it only where the operand has it.
    #[inline(always)]
    fn memory(&mut self, separator: u8, shown: bool, m: Memory) {
        let width = usize::from(m.width);
        let (keyword, len) = KEYWORDS[if width % 8 == 0 && width <= 512 {
            width / 8
        } else {
            65
        }];
        let Some(dst) = self.room::<17>() else {
            return;
        };
        dst[0] = separator;
        dst[1..].copy_from_slice(&keyword);
        // Without the keyword, only its bracket.
        let skip = if shown { usize::from(len) - 1 } else { 0 };
        dst[1 + skip] = b'[';
        self.len += 2 + skip;
        if let Some(target) = m.target {
            // Fast lists the absolute address of a PC-relative operand.
            self.hex(target);
            return self.byte(b']');
        }
        let (base, index) = (m.base != 0, m.index != 0);
        let Some(dst) = self.room::<20>() else {
            return;
        };
        let b = super::names::register(m.base);
        dst[..8].copy_from_slice(&b.bytes);
        let mut at = usize::from(base) * usize::from(b.len);
        // An index follows a base after a plus.
        let x = super::names::register(m.index);
        dst[at] = b'+';
        let plus = usize::from(base);
        dst[at + plus..at + plus + 8].copy_from_slice(&x.bytes);
        at += usize::from(index) * (plus + usize::from(x.len));
        dst[at] = b'*';
        dst[at + 1] = b'0' + m.scale.max(1) % 10;
        at += 2 * usize::from(index && (m.scale > 1 || !base));
        self.len += at;
        let term = base || index;
        let d = m.displacement;
        if d != 0 || !term {
            if term || d < 0 {
                self.byte(if d < 0 { b'-' } else { b'+' });
            }
            self.hex(d.unsigned_abs());
        }
        self.byte(b']')
    }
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
            signed(out, v, size)
        }
        _ => out.write_char('?'),
    }
}

/// A sign-extended immediate: masked to the operation width, or with a
/// sign where the width is unknown.
#[inline(always)]
fn signed<W: Write + ?Sized>(out: &mut W, v: i64, size: u16) -> fmt::Result {
    if (1..=64).contains(&size) {
        hex(out, v as u64 & (u64::MAX >> (64 - size)))
    } else {
        if v < 0 {
            out.write_char('-')?;
        }
        hex(out, v.unsigned_abs())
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

    /// A packed record, which takes the writers of its shape, lists as its
    /// general record does through the operand loop: for every shape with
    /// its own writers, some that fall back, and random bytes in each mode.
    #[test]
    fn shapes_match_operand_loop() {
        use crate::{CompactDecoder, DEFAULT, InstFormatter};
        let cases: &[&[u8]] = &[
            &[0xc3],                                     // none
            &[0x41, 0x50],                               // R
            &[0xe8, 0x10, 0x00, 0x00, 0x00],             // T
            &[0x0f, 0x18, 0x08],                         // M
            &[0x4c, 0x89, 0xc2],                         // RR
            &[0x41, 0x81, 0xf9, 0x00, 0x01, 0x00, 0x00], // RI
            &[0x48, 0x83, 0xc0, 0xf0],                   // RS
            &[0x4a, 0x8b, 0x44, 0x8c, 0x80],             // RM, index
            &[0x48, 0x8d, 0x05, 0x10, 0x00, 0x00, 0x00], // RM, RIP-relative
            &[0x44, 0x89, 0x44, 0x24, 0x08],             // MR
            &[0xc6, 0x40, 0x10, 0x80],                   // MI
            &[0x48, 0x83, 0x48, 0x08, 0xff],             // MS
            &[0x66, 0x0f, 0x3a, 0x0f, 0xc1, 0x08],       // three operands
            &[0x48, 0xa5],                               // string memory
            &[0xc8, 0x10, 0x00, 0x01],                   // two immediates
        ];
        let mut seed = 0x6a09_e667_f3bc_c909u64;
        let mut random = [[0u8; 15]; 3000];
        for bytes in &mut random {
            for b in bytes.iter_mut() {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                *b = seed as u8;
            }
        }
        let mut listed = 0;
        for mode in [16, 32, 64] {
            let profile = Profile { mode, ..DEFAULT };
            let d = CompactDecoder::new(profile).unwrap();
            let mut f = InstFormatter::with_syntax(Syntax::Fast);
            let all = cases.iter().copied().chain(random.iter().map(|b| &b[..]));
            for bytes in all {
                let Ok(inst) = d.decode_inst(bytes, 0x1000, true) else {
                    continue;
                };
                let (mut packed, mut general) = (String::new(), String::new());
                f.format(&inst, bytes, &mut packed).unwrap();
                let record = inst.to_instruction(profile, bytes);
                super::super::format(&record, Syntax::Fast, &mut general).unwrap();
                assert_eq!(packed, general, "{bytes:02x?} in {mode}-bit code");
                // The byte destination, with room for the line or a little
                // less than its text.
                let mut buf = [0xffu8; 200];
                let len = f.format_bytes(&inst, bytes, &mut buf).unwrap();
                assert_eq!(&buf[..len], packed.as_bytes(), "{bytes:02x?}");
                let short = packed.len() - 1;
                assert_eq!(
                    f.format_bytes(&inst, bytes, &mut buf[..short]),
                    Err(varcha_core::Error::Capacity(packed.len()))
                );
                let len = f.format_bytes(&inst, bytes, &mut buf[..packed.len()]);
                assert_eq!(len, Ok(packed.len()));
                assert_eq!(&buf[..packed.len()], packed.as_bytes());
                listed += 1;
            }
        }
        assert!(listed > 4000, "{listed}");
    }

    /// `format_bytes` gives the text of `format` in every syntax.
    #[test]
    fn bytes_match_text() {
        use crate::{CompactDecoder, DEFAULT, InstFormatter};
        let mut seed = 0xbb67_ae85_84ca_a73bu64;
        for syntax in [
            Syntax::Default,
            Syntax::Intel,
            Syntax::Masm,
            Syntax::Nasm,
            Syntax::Gas,
            Syntax::Fast,
        ] {
            let mut f = InstFormatter::with_syntax(syntax);
            for mode in [16, 32, 64] {
                let d = CompactDecoder::new(Profile { mode, ..DEFAULT }).unwrap();
                for _ in 0..1500 {
                    let mut bytes = [0u8; 15];
                    for b in &mut bytes {
                        seed ^= seed << 13;
                        seed ^= seed >> 7;
                        seed ^= seed << 17;
                        *b = seed as u8;
                    }
                    let Ok(inst) = d.decode_inst(&bytes, 0x1000, true) else {
                        continue;
                    };
                    let mut text = String::new();
                    let expected = f.format(&inst, &bytes, &mut text).map(|_| text.len());
                    let mut buf = [0u8; 256];
                    let got = f.format_bytes(&inst, &bytes, &mut buf);
                    match expected {
                        Ok(len) => {
                            assert_eq!(got, Ok(len), "{syntax:?} {bytes:02x?}");
                            assert_eq!(&buf[..len], text.as_bytes());
                        }
                        Err(_) => assert_eq!(got, Err(varcha_core::Error::Unsupported)),
                    }
                }
            }
        }
    }
}
