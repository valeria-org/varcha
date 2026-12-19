//! `Syntax::Fast` with its default options on an unprefixed instruction.
//! This is the plain path specialized to those options: no case, padding,
//! resolver or radix choices remain. The line is assembled in a 64-byte
//! window by copies of fixed size: each piece, such as a mnemonic, a
//! register name or a size keyword, is copied whole from a padded block
//! and the position advances by its length, and hexadecimal digits are
//! computed for all sixteen positions at once. No piece takes a loop or a
//! branch on its length. One UTF-8 check of the fixed window and one write
//! hand the line to the writer.
use super::names;
use super::plain::SIZE_RULES;
use super::view::View;
use super::*;

/// Longest line the window holds. A longer line takes the general path.
const WINDOW: usize = 64;

/// A line under construction. Every copy lands inside `buf` because the
/// position is taken modulo the window; a line that outgrows the window
/// is detected at the end and never written.
#[repr(C, align(16))]
struct Line {
    buf: [u8; WINDOW + 16],
    at: usize,
}

impl Line {
    #[inline(always)]
    fn new() -> Self {
        Self {
            buf: [0; WINDOW + 16],
            at: 0,
        }
    }
    /// Copy a 16-byte block and keep its first `len` bytes.
    #[inline(always)]
    fn block(&mut self, b: [u8; 16], len: usize) {
        let p = self.at % WINDOW;
        self.buf[p..p + 16].copy_from_slice(&b);
        self.at += len;
    }
    /// Copy an 8-byte block and keep its first `len` bytes.
    #[inline(always)]
    fn word(&mut self, b: [u8; 8], len: usize) {
        let p = self.at % WINDOW;
        self.buf[p..p + 8].copy_from_slice(&b);
        self.at += len;
    }
    #[inline(always)]
    fn byte(&mut self, b: u8) {
        self.buf[self.at % WINDOW] = b;
        self.at += 1;
    }
    /// Write `b` only when `on` holds, without a branch.
    #[inline(always)]
    fn byte_if(&mut self, b: u8, on: bool) {
        self.buf[self.at % WINDOW] = b;
        self.at += usize::from(on);
    }
    /// A register name after its separator. IDs outside the table spell `?`.
    #[inline(always)]
    fn register(&mut self, separator: u8, id: u16) {
        self.byte(separator);
        let name = names::register(id);
        self.word(name.bytes, usize::from(name.len));
    }
    /// Hand the line to the writer, or return `None` when it outgrew the
    /// window. Every byte of the window is ASCII, so the check succeeds.
    /// Nearly every line fits the first half, whose check is shorter.
    #[inline(always)]
    fn finish<W: Write + ?Sized>(&self, out: &mut W) -> Option<fmt::Result> {
        let (half, _) = self.buf.split_at(WINDOW / 2);
        let (whole, _) = self.buf.split_at(WINDOW);
        let window = if self.at <= WINDOW / 2 {
            half
        } else if self.at <= WINDOW {
            whole
        } else {
            return None;
        };
        let text = core::str::from_utf8(window).ok()?;
        Some(out.write_str(text.get(..self.at)?))
    }
}

/// The hexadecimal digits of the low `count` nibbles of `n` in upper
/// case, most significant first, as the bytes of a little-endian `u64`.
#[inline(always)]
fn digits(n: u32, count: u32) -> u64 {
    // Each nibble in its own byte, the lowest first.
    let x = u64::from(n);
    let x = (x | x << 16) & 0x0000_ffff_0000_ffff;
    let x = (x | x << 8) & 0x00ff_00ff_00ff_00ff;
    let x = (x | x << 4) & 0x0f0f_0f0f_0f0f_0f0f;
    // `0` to `9`, then `A` to `F`: digits above nine gain seven more.
    let letters = ((x + 0x0606_0606_0606_0606) >> 4) & 0x0101_0101_0101_0101;
    let text = (x + 0x3030_3030_3030_3030 + letters * 7).swap_bytes();
    // Drop the leading zero digits: the first byte holds the first digit.
    text >> ((8 - count) * 8)
}

/// Fast's hexadecimal spelling: upper-case digits, a leading zero before
/// a letter and the suffix `h`.
#[inline(always)]
fn hex(line: &mut Line, n: u64) {
    let count = (67 - (n | 1).leading_zeros()) / 4;
    line.byte_if(b'0', (n >> ((count - 1) * 4)) & 15 > 9);
    if count > 8 {
        line.word(digits((n >> 32) as u32, count - 8).to_le_bytes(), count as usize - 8);
        line.word(digits(n as u32, 8).to_le_bytes(), 8);
    } else {
        line.word(digits(n as u32, count).to_le_bytes(), count as usize);
    }
    line.byte(b'h');
}

/// Size keywords with their opening bracket, padded to 16 bytes.
const fn keyword(text: &[u8]) -> ([u8; 16], usize) {
    let mut b = [0u8; 16];
    let mut n = 0;
    while n < text.len() {
        b[n] = text[n];
        n += 1;
    }
    (b, text.len())
}

static KEYWORDS: [([u8; 16], usize); 10] = [
    keyword(b"? ptr ["),
    keyword(b"byte ptr ["),
    keyword(b"word ptr ["),
    keyword(b"dword ptr ["),
    keyword(b"fword ptr ["),
    keyword(b"qword ptr ["),
    keyword(b"tbyte ptr ["),
    keyword(b"xmmword ptr ["),
    keyword(b"ymmword ptr ["),
    keyword(b"zmmword ptr ["),
];

/// Format with the default Fast options, or return `None` without
/// writing anything.
#[inline(always)]
pub(super) fn fast<'a, V: View<'a>, W: Write + ?Sized>(i: &V, out: &mut W) -> Option<fmt::Result> {
    let (key, size, _) = i.eligible()?;
    // A packed record reads each operand twice: once for its kind, then
    // where it is written. Both reads cost less than one materialized array.
    if !i.fast_operands() {
        return None;
    }
    let (name, len) = i.mnemonic_block()?;
    let mut line = Line::new();
    line.block(name, len);
    write(&mut line, i, i.count(), key, size);
    line.finish(out)
}

#[inline(always)]
fn write<'a, V: View<'a>>(line: &mut Line, i: &V, count: usize, key: u16, size: u16) {
    if count > 0 {
        operand(line, i, i.operand(0), b' ', key, size);
    }
    if count > 1 {
        operand(line, i, i.operand(1), b',', key, size);
    }
    if count > 2 {
        operand(line, i, i.operand(2), b',', key, size);
    }
    if count > 3 {
        operand(line, i, i.operand(3), b',', key, size);
    }
    if count > 4 {
        operand(line, i, i.operand(4), b',', key, size);
    }
}

#[inline(always)]
fn operand<'a, V: View<'a>>(
    line: &mut Line,
    i: &V,
    a: Operand<'a>,
    separator: u8,
    key: u16,
    size: u16,
) {
    match a {
        Operand::Reg(id) => line.register(separator, id),
        Operand::Mem(m) => memory(line, i, key, m, separator),
        Operand::Imm(v) | Operand::Target(v) => {
            line.byte(separator);
            hex(line, v);
        }
        Operand::Signed(v) => {
            line.byte(separator);
            if (1..=64).contains(&size) {
                hex(line, v as u64 & (u64::MAX >> (64 - size)));
            } else {
                line.byte_if(b'-', v < 0);
                hex(line, v.unsigned_abs());
            }
        }
        _ => line.byte(b'?'),
    }
}

#[inline]
fn memory<'a, V: View<'a>>(line: &mut Line, i: &V, key: u16, m: Memory, separator: u8) {
    line.byte(separator);
    if m.width != 0 && size_shown(i, key, &m) {
        let k = match m.width {
            8 => 1,
            16 => 2,
            32 => 3,
            48 => 4,
            64 => 5,
            80 => 6,
            128 => 7,
            256 => 8,
            512 => 9,
            _ => 0,
        };
        let (text, len) = KEYWORDS[k];
        line.block(text, len);
    } else {
        line.byte(b'[');
    }
    if let Some(target) = m.target {
        // Fast lists the absolute address of a PC-relative operand.
        hex(line, target);
        return line.byte(b']');
    }
    let term = m.base != 0 || m.index != 0;
    if m.base != 0 {
        let name = names::register(m.base);
        line.word(name.bytes, usize::from(name.len));
    }
    if m.index != 0 {
        if m.base != 0 {
            line.register(b'+', m.index);
        } else {
            let name = names::register(m.index);
            line.word(name.bytes, usize::from(name.len));
        }
        if m.scale > 1 || m.base == 0 {
            line.byte(b'*');
            line.byte(b'0' + m.scale.max(1) % 10);
        }
    }
    let d = m.displacement;
    if d != 0 || !term {
        if term {
            line.byte(if d < 0 { b'-' } else { b'+' });
        } else {
            line.byte_if(b'-', d < 0);
        }
        hex(line, d.unsigned_abs());
    }
    line.byte(b']')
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
        let mut line = Line::new();
        hex(&mut line, n);
        let mut s = String::new();
        line.finish(&mut s).unwrap().unwrap();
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
    fn keywords() {
        for (k, text) in ["? ptr [", "byte ptr [", "zmmword ptr ["]
            .into_iter()
            .zip([0, 1, 9])
            .map(|(t, k)| (k, t))
        {
            let (b, len) = KEYWORDS[k];
            assert_eq!(&b[..len], text.as_bytes());
        }
    }
}
