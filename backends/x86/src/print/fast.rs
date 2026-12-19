//! `Syntax::Fast` with its default options on an unprefixed instruction.
//! This is the plain path specialized to those options: no case, padding,
//! resolver or radix choices remain. Every piece of text is a `&'static
//! str` validated at compile time, such as `,rax` or `,qword ptr [`, and
//! goes straight to the writer, so no line buffer needs a UTF-8 check.
use super::names::{COUNT, TABLE};
use super::plain::SIZE_RULES;
use super::view::{Form, View};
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

/// As [fast] into a 128-byte buffer for a packed record whose cached `form`
/// qualifies for the Fast byte path (`fast_len != 0`) and whose operand shape
/// is in `FAST_SHAPES`. Every write stays within `LINE = 128` bytes by
/// construction so no piece checks buffer bounds or branches on length.
#[inline(always)]
pub(super) fn fast_bytes_packed(inst: &Inst, form: &Form, out: &mut [u8; LINE]) -> Option<usize> {
    let mlen = usize::from(form.fast_len);
    if mlen == 0 {
        return None;
    }
    let kinds = inst.raw_kinds();
    out[..16].copy_from_slice(&form.padded);
    let len = mlen.min(16);
    match kinds {
        0 => Some(len),
        R => Some(write_register(out, len, b' ', inst.raw_slot(0))),
        T => {
            out[len] = b' ';
            Some(write_hex_target(out, len + 1, inst.raw_disp()))
        }
        RR => {
            let len = write_register(out, len, b' ', inst.raw_slot(0));
            Some(write_register(out, len, b',', inst.raw_slot(1)))
        }
        RI => {
            let len = write_register(out, len, b' ', inst.raw_slot(0));
            out[len] = b',';
            Some(write_hex(out, len + 1, inst.first_imm()))
        }
        RS => {
            let len = write_register(out, len, b' ', inst.raw_slot(0));
            Some(write_signed(
                out,
                len,
                b',',
                inst.first_imm() as i64,
                form.fast_size,
            ))
        }
        _ => fast_bytes_other(inst, form, kinds, out, len),
    }
}

/// Memory and three-operand shapes for `fast_bytes_packed`, sharing one
/// `write_memory` body to keep code size compact.
#[inline(always)]
fn fast_bytes_other(
    inst: &Inst,
    form: &Form,
    kinds: u32,
    out: &mut [u8; LINE],
    mut len: usize,
) -> Option<usize> {
    if kinds >= 512 || FAST_SHAPES[(kinds >> 6) as usize] & (1u64 << (kinds & 63)) == 0 {
        return None;
    }
    let k0 = kinds & 7;
    let k1 = (kinds >> 3) & 7;
    let k2 = kinds >> 6;
    let mut reg_slot = 0u32;
    if k0 == R {
        len = write_register(out, len, b' ', inst.raw_slot(0));
        reg_slot = 1;
    }
    if k0 == M || k1 == M {
        let sep = if k0 == M { b' ' } else { b',' };
        len = write_memory(out, len, sep, form.fast_flags, inst.raw_fast_memory());
    }
    if k1 == R {
        len = write_register(out, len, b',', inst.raw_slot(reg_slot));
        reg_slot += 1;
    }
    if k2 == R {
        len = write_register(out, len, b',', inst.raw_slot(reg_slot));
    }
    let tail = if k2 == I || k2 == S {
        k2
    } else if k1 == I || k1 == S {
        k1
    } else if k0 == I || k0 == S {
        k0
    } else {
        0
    };
    if tail != 0 {
        let sep = if k0 == tail { b' ' } else { b',' };
        if tail == I {
            let at = len.min(94);
            out[at] = sep;
            len = write_hex(out, at + 1, inst.first_imm());
        } else {
            len = write_signed(out, len, sep, inst.first_imm() as i64, form.fast_size);
        }
    }
    Some(len)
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
/// The kinds of three operands handled directly by `fast_bytes_packed`.
const RRR: u32 = R | R << 3 | R << 6;
const RRI: u32 = R | R << 3 | I << 6;
const RRS: u32 = R | R << 3 | S << 6;
const RMI: u32 = R | M << 3 | I << 6;
const RMS: u32 = R | M << 3 | S << 6;

const FAST_SHAPES: [u64; 8] = {
    let shapes = [
        0, R, I, S, T, M, RR, RI, RS, RM, MR, MI, MS, RRR, RRI, RRS, RMI, RMS,
    ];
    let mut bits = [0u64; 8];
    let mut k = 0;
    while k < shapes.len() {
        let s = shapes[k] as usize;
        bits[s >> 6] |= 1u64 << (s & 63);
        k += 1;
    }
    bits
};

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

/// Room for the longest line of a shape (at most 114 bytes including the
/// widest move past its end) inside a 128-byte buffer. Every write in
/// `fast_bytes_packed` stays within `LINE` by construction.
pub(super) const LINE: usize = 128;

/// The keyword of a memory operand by width in bytes (without `[`), padded
/// to sixteen, with its length. Other widths read `? ptr `.
const KEYWORDS: [([u8; 16], u8); 66] = {
    const fn entry(text: &[u8]) -> ([u8; 16], u8) {
        assert!(text.len() <= 12);
        let mut padded = [0; 16];
        let mut k = 0;
        while k < text.len() {
            padded[k] = text[k];
            k += 1;
        }
        (padded, text.len() as u8)
    }
    let mut t = [entry(b"? ptr "); 66];
    t[0] = entry(b"");
    t[1] = entry(b"byte ptr ");
    t[2] = entry(b"word ptr ");
    t[4] = entry(b"dword ptr ");
    t[6] = entry(b"fword ptr ");
    t[8] = entry(b"qword ptr ");
    t[10] = entry(b"tbyte ptr ");
    t[16] = entry(b"xmmword ptr ");
    t[32] = entry(b"ymmword ptr ");
    t[64] = entry(b"zmmword ptr ");
    t
};

/// Segment override prefixes (`es:`..`gs:`) by 3-bit index in `Form::fast_flags`.
const SEGMENTS: [[u8; 4]; 8] = [
    [0; 4], *b"es:\0", *b"cs:\0", *b"ss:\0", *b"ds:\0", *b"fs:\0", *b"gs:\0", [0; 4],
];

/// Eight upper-case hexadecimal digits of `x`, most significant first.
#[inline(always)]
fn hex8(x: u32) -> [u8; 8] {
    let x = u64::from(x);
    let x = (x | x << 16) & 0x0000_ffff_0000_ffff;
    let x = (x | x << 8) & 0x00ff_00ff_00ff_00ff;
    let x = (x | x << 4) & 0x0f0f_0f0f_0f0f_0f0f;
    let letters = (x + 0x0606_0606_0606_0606) >> 4 & 0x0101_0101_0101_0101;
    (x + 0x3030_3030_3030_3030 + letters * 7).to_be_bytes()
}

/// Write `separator` followed by register `id` in one 8-byte store.
#[inline(always)]
fn write_register(out: &mut [u8; LINE], at: usize, separator: u8, id: u16) -> usize {
    let at = at.min(LINE - 8);
    let raw = super::names::packed(id);
    let word = u64::from(separator) | (raw << 8);
    out[at..at + 8].copy_from_slice(&word.to_le_bytes());
    at + 1 + (((raw >> 56) as usize) & 7)
}

/// Write Fast hex (`0` before leading `A..F`, upper-case digits, `h` suffix),
/// biased toward 32-bit immediates and displacements.
#[inline(always)]
fn write_hex(out: &mut [u8; LINE], at: usize, n: u64) -> usize {
    let at = at.min(LINE - 18);
    out[at] = b'0';
    if n <= 0xffff_ffff {
        write_hex32(out, at, n as u32)
    } else {
        write_hex64_cold(out, at, n)
    }
}

#[cold]
#[inline(never)]
fn write_hex64_cold(out: &mut [u8; LINE], at: usize, n: u64) -> usize {
    write_hex64(out, at, n)
}

/// Write Fast hex for branch targets and RIP-relative addresses (usually > 32
/// bits in 64-bit code), kept separate from `write_hex` so their branch
/// predictors do not interfere.
#[inline(always)]
fn write_hex_target(out: &mut [u8; LINE], at: usize, n: u64) -> usize {
    let at = at.min(LINE - 18);
    out[at] = b'0';
    if n > 0xffff_ffff {
        write_hex64(out, at, n)
    } else {
        write_hex32(out, at, n as u32)
    }
}

#[inline(always)]
fn write_hex32(out: &mut [u8; LINE], at: usize, x: u32) -> usize {
    let at = at.min(LINE - 18);
    let digits = ((35 - (x | 1).leading_zeros()) / 4) as usize;
    let shifted = x << ((8 - digits) * 4);
    let lead = usize::from(shifted >= 0xa000_0000);
    out[at + lead..at + lead + 8].copy_from_slice(&hex8(shifted));
    out[at + lead + digits] = b'h';
    at + lead + digits + 1
}

/// Write a 64-bit value with `n > 0xffff_ffff` as two scalar `hex8` stores
/// (high non-zero digits overlapping low 8 digits) to avoid SSE2 `bswap` bloat.
#[inline(always)]
fn write_hex64(out: &mut [u8; LINE], at: usize, n: u64) -> usize {
    let at = at.min(LINE - 18);
    let hi = (n >> 32) as u32;
    let hi_digits = ((35 - hi.leading_zeros()) / 4) as usize;
    let hi_shifted = hi << ((8 - hi_digits) * 4);
    let lead = usize::from(hi_shifted >= 0xa000_0000);
    out[at + lead..at + lead + 8].copy_from_slice(&hex8(hi_shifted));
    out[at + lead + hi_digits..at + lead + hi_digits + 8].copy_from_slice(&hex8(n as u32));
    out[at + lead + hi_digits + 8] = b'h';
    at + lead + hi_digits + 9
}

#[inline(always)]
fn write_signed(out: &mut [u8; LINE], at: usize, sep: u8, v: i64, size: u16) -> usize {
    let at = at.min(94);
    out[at] = sep;
    let mut len = at + 1;
    let val = if (1..=64).contains(&size) {
        v as u64 & (u64::MAX >> (64 - size))
    } else {
        if v < 0 {
            out[len] = b'-';
            len += 1;
        }
        v.unsigned_abs()
    };
    write_hex(out, len, val)
}

/// Write a memory operand for `fast_bytes_packed`, including optional size
/// keyword and segment override prefix, with all bounds statically provable.
#[inline(always)]
fn write_memory(out: &mut [u8; LINE], at: usize, separator: u8, flags: u8, m: Memory) -> usize {
    let mut len = at.min(24);
    out[len] = separator;
    len += 1;
    let width = usize::from(m.width);
    let raw_idx = if width & 7 == 0 && width <= 512 {
        width >> 3
    } else {
        65
    };
    let (keyword, kw_len) = KEYWORDS[if flags & 8 != 0 { raw_idx } else { 0 }];
    out[len..len + 16].copy_from_slice(&keyword);
    len += usize::from(kw_len).min(12);
    let seg = usize::from(flags & 7);
    out[len..len + 4].copy_from_slice(&SEGMENTS[seg]);
    len += if seg != 0 { 3 } else { 0 };
    out[len] = b'[';
    len += 1;
    if let Some(target) = m.target {
        len = write_hex_target(out, len, target);
        out[len] = b']';
        return len + 1;
    }
    let base = m.base != 0;
    let index = m.index != 0;
    if base {
        let b_raw = super::names::packed(m.base);
        out[len..len + 8].copy_from_slice(&b_raw.to_le_bytes());
        len += ((b_raw >> 56) as usize) & 7;
    }
    if index {
        let x_raw = super::names::packed(m.index);
        let word = if base {
            u64::from(b'+') | (x_raw << 8)
        } else {
            x_raw
        };
        out[len..len + 8].copy_from_slice(&word.to_le_bytes());
        len += usize::from(base) + (((x_raw >> 56) as usize) & 7);
        if m.scale > 1 || !base {
            out[len] = b'*';
            out[len + 1] = b'0' + (m.scale.max(1) & 15);
            len += 2;
        }
    }
    let term = base | index;
    let d = m.displacement;
    if d != 0 || !term {
        if term || d < 0 {
            out[len] = if d < 0 { b'-' } else { b'+' };
            len += 1;
        }
        len = write_hex(out, len, d.unsigned_abs());
    }
    out[len] = b']';
    len + 1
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

    /// `fast_bytes_packed` handles `LOCK`, wide `NOP`, segment overrides,
    /// three-operand forms and 64-bit immediates/targets directly, while
    /// falling back for branch hints and `notrack`.
    #[test]
    fn fast_bytes_extended_cases() {
        use crate::{CompactDecoder, DEFAULT, InstFormatter};
        let direct: &[&[u8]] = &[
            &[0xf0, 0xff, 0x08],                            // lock dec dword ptr [rax]
            &[0xf0, 0x48, 0xff, 0x00],                      // lock inc qword ptr [rax]
            &[0xf0, 0x01, 0x08],                            // lock add [rax],ecx
            &[0x0f, 0x1f, 0x44, 0x00, 0x00],                // nop dword ptr [rax+rax+0h]
            &[0x2e, 0x0f, 0x1f, 0x84, 0x00, 0, 0, 0, 0],    // nop word ptr cs:[rax+rax+0h]
            &[0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0], // mov rax,fs:[28h]
            &[0x65, 0x48, 0x8b, 0x00],                      // mov rax,gs:[rax]
            &[0x48, 0x6b, 0xc0, 0x0a],                      // imul rax,rax,0Ah
            &[0x48, 0x69, 0x44, 0x24, 0x10, 0, 1, 0, 0],    // imul rax,[rsp+10h],100h
            &[0x0f, 0xc6, 0xc1, 0x1b],                      // shufps xmm0,xmm1,1Bh
            &[0x66, 0x0f, 0x70, 0xc1, 0xe4],                // pshufd xmm0,xmm1,0E4h
            &[0xf2, 0x0f, 0x70, 0xc1, 0x4e],                // pshuflw xmm0,xmm1,4Eh
            &[0x48, 0x0f, 0xa4, 0xc8, 0x04],                // shld rax,rcx,4h
            &[0x48, 0x0f, 0xa5, 0xc8],                      // shld rax,rcx,cl
            &[0x48, 0xb8, 0xf0, 0xde, 0xbc, 0x9a, 0x78, 0x56, 0x34, 0x12], // movabs 64-bit
            &[0x48, 0xb8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], // movabs u64::MAX
            &[0x48, 0x8b, 0x04, 0x85, 0x10, 0, 0, 0],       // scaled index without base
            &[0x48, 0x8b, 0x40, 0xf0],                      // negative disp
            &[0x48, 0x8d, 0x05, 0x10, 0, 0, 0],             // RIP-relative memory
            &[0xe8, 0x10, 0, 0, 0],                         // relative call target
        ];
        let fallback: &[&[u8]] = &[
            &[0x3e, 0xff, 0xe0], // notrack jmp rax
            &[0x2e, 0x74, 0x10], // branch-not-taken hint
        ];
        let d = CompactDecoder::new(DEFAULT).unwrap();
        let mut f = InstFormatter::with_syntax(Syntax::Fast);
        for ip in [0x1000u64, 0x1_4000_1000, 0x000a_0000_0000] {
            for bytes in direct {
                let inst = d.decode_inst(bytes, ip, true).unwrap();
                let form = Form::of(&inst);
                let mut raw = [0u8; LINE];
                let fast_len = fast_bytes_packed(&inst, &form, &mut raw).unwrap_or_else(|| {
                    panic!("expected direct fast_bytes_packed for {bytes:02x?}")
                });
                let record = inst.to_instruction(DEFAULT, bytes);
                let mut general = String::new();
                super::super::format(&record, Syntax::Fast, &mut general).unwrap();
                assert_eq!(
                    &raw[..fast_len],
                    general.as_bytes(),
                    "{bytes:02x?} @{ip:#x}"
                );
                let mut buf = [0u8; 256];
                let got = f.format_bytes(&inst, bytes, &mut buf).unwrap();
                assert_eq!(&buf[..got], general.as_bytes(), "{bytes:02x?} @{ip:#x}");
                let short = general.len() - 1;
                assert_eq!(
                    f.format_bytes(&inst, bytes, &mut buf[..short]),
                    Err(varcha_core::Error::Capacity(general.len()))
                );
                assert_eq!(
                    f.format_bytes(&inst, bytes, &mut buf[..general.len()]),
                    Ok(general.len())
                );
            }
            for bytes in fallback {
                let inst = d.decode_inst(bytes, ip, true).unwrap();
                let form = Form::of(&inst);
                let mut raw = [0u8; LINE];
                assert!(
                    fast_bytes_packed(&inst, &form, &mut raw).is_none(),
                    "expected fallback for {bytes:02x?}"
                );
                let record = inst.to_instruction(DEFAULT, bytes);
                let mut general = String::new();
                super::super::format(&record, Syntax::Fast, &mut general).unwrap();
                let mut buf = [0u8; 256];
                let got = f.format_bytes(&inst, bytes, &mut buf).unwrap();
                assert_eq!(&buf[..got], general.as_bytes(), "{bytes:02x?} @{ip:#x}");
            }
        }
    }
}
