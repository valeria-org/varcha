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
                listed += 1;
            }
        }
        assert!(listed > 4000, "{listed}");
    }
}
