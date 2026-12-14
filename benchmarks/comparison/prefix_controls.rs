//! Optional same-length controls for older prefix coverage. Never replace a
//! successful row or a reported incomplete input. Only the explicit JMPABS
//! and xstate controls project archived Invalid results onto known layouts.
use super::{Counts, old, original};

type Row<'a> = old::Result<(old::Instruction<'a>, original::Fields)>;

// Exact first instructions from random rows 16292, 22008, 54308 and
// 63268. A trailing suffix may be present when comparing the whole input.
#[cfg(rex2_xstate)]
fn xstate_sample(bytes: &[u8]) -> Option<(usize, &'static str)> {
    Some(match bytes {
        [0xd5, 0xeb, 0xae, 0xb5, 0x7f, 0x8f, 0x80, 0xfd, ..] => (8, "xsaveopt64"),
        [0xd5, 0x98, 0xae, 0x72, 0x2a, ..] => (5, "xsaveopt64"),
        [0xd5, 0xe9, 0xc7, 0x22, ..] => (4, "xsavec64"),
        [0xd5, 0xa9, 0xc7, 0xa4, 0x77, 0x68, 0x44, 0x5d, 0xb9, ..] => (9, "xsavec64"),
        _ => return None,
    })
}

pub(super) fn expected<'a>(
    p: old::Profile,
    bytes: &'a [u8],
    ip: u64,
    last: bool,
    archived: Row<'a>,
    scratch: &'a mut [u8; 15],
    counts: &mut Counts,
) -> Row<'a> {
    #[cfg(rex2_xstate)]
    if p.mode == 64
        && p.options & original::STRICT_ENCODING == 0
        && let Some((n, name)) = xstate_sample(bytes)
    {
        // APX rev. 9 p. 23. REX + 0F preserves W, low extension bits
        // and every offset. Only the prefix length and EGPRs change.
        assert_eq!(archived, Err(old::Error::Invalid));
        counts.xstate_controls += 1;
        let control = &mut scratch[..n];
        control.copy_from_slice(&bytes[..n]);
        control[0] = 0x40 | (bytes[1] & 15);
        control[1] = 0x0f;
        let (mut i, mut fields) =
            original::decode_fields(p, control, ip, last).expect("archived REX control");
        assert_eq!((i.mnemonic, i.modifiers, i.bytes.len()), (name, 0, n));
        assert_eq!((fields.prefixes.len, fields.opcode.offset), (1, 2));
        fields.prefixes.len = 2;
        assert_eq!(i.operands().len(), 1);
        let old::Operand::Mem(mem) = &mut i.operands[0] else {
            panic!("missing state memory operand");
        };
        assert_eq!(mem.width, 0);
        let reg = |index| original::Register::gpr(index, 64).unwrap().id();
        match bytes[1] {
            0x98 => {
                assert_eq!(mem.base, reg(2));
                mem.base = reg(18);
            }
            0xa9 => {
                assert_eq!((mem.base, mem.index, mem.scale), (reg(15), reg(6), 2));
                mem.index = reg(22);
            }
            _ => {}
        }
        i.bytes = &bytes[..n];
        i.code |= 1 << 20; // public REX2 form-ID bit
        i.modifiers = original::REX2 | original::INVALID_ENCODING;
        i.available = false;
        return Ok((i, fields));
    }
    #[cfg(structural_jmpabs)]
    if p.mode == 64
        && p.options & original::STRICT_ENCODING == 0
        && let [0xd5, rex, 0xa1, ..] = bytes
        && rex & 0x88 == 8
    {
        // APX rev. 7 §3.1.3.3. Only W changes. The other payload bits
        // are ignored, and M0=0 always places the imm64 at offset 3.
        assert_eq!(archived, Err(old::Error::Invalid));
        counts.jmpabs_controls += 1;
        let n = bytes.len().min(11);
        let control = &mut scratch[..n];
        control.copy_from_slice(&bytes[..n]);
        control[1] &= !8;
        let valid = original::decode_fields(p, control, ip, last);
        if n < 11 {
            let error = if last {
                old::Error::Truncated
            } else {
                old::Error::NeedMore(11 - n)
            };
            assert_eq!(valid, Err(error));
            return valid;
        }
        let (mut i, fields) = valid.expect("archived JMPABS W=0 control");
        assert_eq!(i.mnemonic, "jmpabs");
        assert_eq!(i.modifiers, original::REX2);
        assert_eq!(i.available, p.options & original::APX != 0);
        assert_eq!(i.bytes.len(), 11);
        i.bytes = &bytes[..11];
        i.modifiers |= original::INVALID_ENCODING;
        i.available = false;
        return Ok((i, fields));
    }
    if !cfg!(any(scalar_repeat, redundant_selectors))
        || !matches!(archived, Err(old::Error::Unsupported))
    {
        return archived;
    }
    let data = &bytes[..bytes.len().min(15)];
    let early = p.extensions_2 & original::EARLY_JCC != 0;
    let (mut segment, mut rep, mut n) = (0, 0, 0);
    for &b in data {
        match b {
            0x64..=0x67 if early => break,
            0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65 => {
                if p.mode != 64 || matches!(b, 0x64 | 0x65) || !matches!(segment, 0x64 | 0x65) {
                    segment = b;
                }
            }
            0x66 | 0x67 | 0xf0 => {}
            0xf1 if p.extensions_2 & original::EARLY_LOCK != 0 => {}
            0x40..=0x4f if p.mode == 64 => {}
            0xf2 | 0xf3 => rep = b,
            _ => break,
        }
        n += 1;
    }
    if rep == 0 {
        return archived;
    }
    if cfg!(redundant_selectors) && data[..n].contains(&0x66) && selected(&data[n..], p, rep) {
        // Preserve the last selector in either order. The archived decoder
        // handles repeated F2/F3 and the original LOCK/REX positions.
        let control = &mut scratch[..data.len()];
        control.copy_from_slice(data);
        for b in &mut control[..n] {
            if *b == 0x66 {
                *b = rep;
            }
        }
        counts.prefix_controls += 1;
        let (mut i, f) = original::decode_fields(p, control, ip, last)?;
        i.bytes = &bytes[..i.bytes.len()];
        return Ok((i, f));
    }
    if !cfg!(scalar_repeat) || !covered(&data[n..], p, early) {
        return archived;
    }
    // A segment placeholder keeps every byte offset, including relative
    // addresses, REX cancellation, the 15-byte limit and partial fields.
    // Reuse the effective segment if present, or supply a removable ES.
    let bytes_for_control = &mut scratch[..data.len()];
    bytes_for_control.copy_from_slice(data);
    for x in &mut bytes_for_control[..n] {
        if matches!(*x, 0xf2 | 0xf3) {
            *x = if segment == 0 { 0x26 } else { segment };
        }
    }
    counts.prefix_controls += 1;
    let (mut i, f) = original::decode_fields(p, bytes_for_control, ip, last)?;
    assert_eq!(i.modifiers & (original::HINT_F2 | original::HINT_F3), 0);
    if segment == 0 {
        assert_eq!(i.modifiers & original::SEGMENT_MASK, 0x2600);
        i.modifiers &= !original::SEGMENT_MASK;
    }
    i.modifiers |= if rep == 0xf2 {
        original::HINT_F2
    } else {
        original::HINT_F3
    };
    i.bytes = &bytes[..i.bytes.len()];
    Ok((i, f))
}

// Only the extra assigned selectors checked against XED. 0F 10 and 11
// already worked in the archive and every other selector stays strict.
fn selected(body: &[u8], p: old::Profile, rep: u8) -> bool {
    let op = match *body {
        [0x0f, ..] if p.extensions_2 & original::POP_CS != 0 => return false,
        [0x0f, 0x3a, 0xf0, ..] => return rep == 0xf3,
        [0x0f, op, ..] => op,
        [0xd5, 0x80..=0xff, op, ..] if p.mode == 64 => op,
        _ => return false,
    };
    matches!(op, 0x51 | 0x58..=0x5a | 0x5c..=0x5f | 0x70 | 0xe6)
        || rep == 0xf3 && matches!(op, 0x52 | 0x53 | 0x5b | 0x6f | 0x7f)
}

fn covered(body: &[u8], p: old::Profile, early: bool) -> bool {
    let group = |mr: u8| (mr >> 3) & 7;
    // REX2 contains the map bit. In long mode D5 is not AAD.
    let mut mapped = [0; 3];
    let body = if p.mode == 64 && body.first() == Some(&0xd5) {
        let [_, payload, tail @ ..] = body else {
            return false;
        };
        if payload & 0x80 == 0 {
            tail
        } else {
            let n = 2.min(tail.len());
            mapped[0] = 0x0f;
            mapped[1..=n].copy_from_slice(&tail[..n]);
            &mapped[..=n]
        }
    } else {
        body
    };
    match *body {
        [0x60..=0x6f, ..] if early => true,
        [0x0f, ..] if p.extensions_2 & original::POP_CS != 0 => false,
        [0x0f, 0xba, mr, ..] => group(mr) == 4,
        [0x0f, op, ..] => matches!(op, 0x02..=0x03 | 0x05..=0x08 | 0x0b | 0x30..=0x35
                | 0x40..=0x4f | 0x80..=0xa5 | 0xa8..=0xaa | 0xac..=0xad
                | 0xaf | 0xb2 | 0xb4..=0xb7 | 0xb9 | 0xbe | 0xbf | 0xc8..=0xcf | 0xff),
        [0x80..=0x83, mr, ..] => group(mr) == 7,
        [0xf6 | 0xf7, mr, ..] => !matches!(group(mr), 2 | 3),
        [0xff, mr, ..] => group(mr) >= 2,
        [0x62 | 0xc4 | 0xc5, mr, ..] => p.mode != 64 && mr < 0xc0,
        [0x8f] => true,
        [0x8f, mr, ..] => mr & 31 < 8,
        [op, ..] => matches!(op, 0x00..=0x0e | 0x10..=0x61 | 0x63 | 0x68..=0x6b
            | 0x70..=0x7f | 0x84 | 0x85 | 0x8a..=0x8e | 0x98..=0xa3 | 0xa8 | 0xa9
            | 0xb0..=0xbf | 0xc8..=0xcf | 0xd4..=0xdf | 0xe4..=0xef
            | 0xf1 | 0xf4 | 0xf5 | 0xf8..=0xfd),
        [] => false,
    }
}
