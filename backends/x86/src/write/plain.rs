//! Direct encoding of the plain integer forms of the primary and 0F maps.
//!
//! These recipes have no mandatory prefix, opcode map selector, vector
//! payload or feature requirement. The table holds the result of the
//! ordinary handwritten rules for each opcode and group, evaluated at
//! compile time: the recipe name and layout, the LOCK policy and the
//! operand size selected by 66h or REX.W in each mode.
//!
//! [`encode`] accepts only records the checked encoder would also accept
//! and produces the same bytes. Anything else, including every error,
//! returns `None`, and the caller runs the general encoder, which owns
//! validation and error precedence.
use super::*;
use forms::plain::{Layout, recipe};

#[derive(Clone, Copy)]
struct Entry {
    name: &'static str,
    layout: Layout,
    flags: u8,
    /// Operand size by mode (16, 32, 64) and selector (none, 66h, REX.W)
    /// without `AMD_BRANCHES`, as `forms::profile_size` computes it.
    sizes: [[u8; 3]; 3],
}

/// `forms::lockable` holds for the name.
const LOCKABLE: u8 = 1;
/// Reserved in 64-bit mode, as `forms::invalid_mode` reports.
const INVALID64: u8 = 2;
/// Requires 64-bit mode (MOVSXD).
const LONG_ONLY: u8 = 4;
/// CMOVcc, which `NO_CMOV` excludes.
const CMOV: u8 = 8;
/// LEA, which requires a memory source.
const ADDRESS: u8 = 16;
/// 0F map.
const ESCAPE: u8 = 32;
/// The low opcode bits hold a register.
const EMBEDDED: u8 = 64;

const MISS: Option<Entry> = None;
const PRIMARY: usize = 0x200;
/// Grouped opcodes of the two maps, each with eight entries after PRIMARY.
const GROUPS: usize = {
    let mut n = 0;
    let mut op = 0;
    while op < PRIMARY {
        n += forms::grouped(op as u16) as usize;
        op += 1;
    }
    n
};
const CAPACITY: usize = PRIMARY + GROUPS * 8;

const fn size(mode: u32, op: u16, g: u8, os: bool, w: bool) -> u8 {
    match forms::branch_size(&Profile::new(Target::X86, mode), op, g, os, w) {
        Some(s) => s,
        None => forms::integer_size(mode, op, g, os, w),
    }
}

const fn flag(set: bool, bit: u8) -> u8 {
    if set { bit } else { 0 }
}

/// The plain opcodes `forms::invalid_mode` reserves in long mode.
const fn invalid64(op: u16) -> bool {
    matches!(op, 0x82)
}

const fn entry(op: u16, g: u8) -> Option<Entry> {
    // UD2 belongs to the system family and the wide NOP to the hint space.
    // Both reach other recipes before the plain table in `forms::form`.
    if matches!(op, 0x10b | 0x11f) {
        return None;
    }
    let Some((name, layout)) = recipe(op, g, 0) else {
        return None;
    };
    let modes = [16, 32, 64];
    let mut sizes = [[0; 3]; 3];
    let mut m = 0;
    while m < 3 {
        sizes[m] = [
            size(modes[m], op, g, false, false),
            size(modes[m], op, g, true, false),
            size(modes[m], op, g, false, true),
        ];
        m += 1;
    }
    Some(Entry {
        name,
        layout,
        flags: flag(forms::lockable(name), LOCKABLE)
            | flag(invalid64(op), INVALID64)
            | flag(op == 0x63, LONG_ONLY)
            | flag(matches!(op, 0x140..=0x14f), CMOV)
            | flag(op == 0x8d, ADDRESS)
            | flag(op >= 0x100, ESCAPE)
            | flag(forms::embedded(op), EMBEDDED),
        sizes,
    })
}

/// Opcode keys below PRIMARY. A grouped key holds the index of its first
/// group entry, plus GROUPED. Zero marks a key without a plain recipe.
const GROUPED: u16 = 0x8000;
static INDEX: [u16; PRIMARY] = {
    let mut index = [0; PRIMARY];
    let mut base = PRIMARY;
    let mut op = 0;
    while op < PRIMARY {
        if forms::grouped(op as u16) {
            index[op] = GROUPED | base as u16;
            base += 8;
        } else {
            index[op] = op as u16;
        }
        op += 1;
    }
    assert!(base == CAPACITY);
    index
};

static ENTRIES: [Option<Entry>; CAPACITY] = {
    let mut entries = [MISS; CAPACITY];
    let mut op = 0;
    while op < PRIMARY {
        let k = INDEX[op];
        if k & GROUPED != 0 {
            let base = (k & !GROUPED) as usize;
            let mut g = 0;
            while g < 8 {
                entries[base + g] = entry(op as u16, g as u8);
                g += 1;
            }
        } else {
            entries[op] = entry(op as u16, forms::NONE);
        }
        op += 1;
    }
    entries
};

#[inline(always)]
fn lookup(op: u16, g: u8) -> Option<&'static Entry> {
    let k = *INDEX.get(usize::from(op))?;
    let n = if k & GROUPED != 0 {
        if g >= 8 {
            return None;
        }
        usize::from(k & !GROUPED) + usize::from(g)
    } else {
        if g != forms::NONE {
            return None;
        }
        usize::from(k)
    };
    ENTRIES[n].as_ref()
}

/// Modifiers this path encodes. Everything else uses the general encoder.
const MODIFIERS: u64 = LOCK | ADDR_OVERRIDE | SEGMENT_MASK;

/// The `Slot::Unsigned` rule of the general encoder.
#[inline(always)]
fn unsigned(a: Operand<'_>, n: u8) -> Option<(u64, u8)> {
    let value = match a {
        Operand::Imm(x) => x,
        Operand::Signed(x) if fits(x, n) => x as u64 & (u64::MAX >> (64 - 8 * n)),
        _ => return None,
    };
    if n < 8 && value >= 1u64 << (n * 8) {
        return None;
    }
    Some((value, n))
}

/// The `Slot::Signed` rule of the general encoder.
#[inline(always)]
fn signed(a: Operand<'_>, n: u8) -> Option<(u64, u8)> {
    let v = match a {
        Operand::Signed(v) => v,
        Operand::Imm(x) => i64::try_from(x).ok()?,
        _ => return None,
    };
    fits(v, n).then_some((v as u64, n))
}

/// A full-width immediate, sign-extended from four bytes for 64-bit operands.
#[inline(always)]
fn immediate(a: Operand<'_>, size: u8) -> Option<(u64, u8)> {
    if size == 8 {
        signed(a, 4)
    } else {
        unsigned(a, size)
    }
}

/// The `Slot::Rm` rule of the general encoder for plain forms, whose
/// memory operands have the register width and no compressed displacement.
#[inline(always)]
fn rm(parts: &mut Parts, a: Operand<'_>, n: u8, bits: u8, mode: u32) -> Option<()> {
    match a {
        Operand::Reg(_) => {
            parts.base = parts.register(a, n).ok()?;
            parts.modrm = 0xc0 | (parts.base & 7);
        }
        Operand::Mem(m) if m.width == u16::from(n) * 8 => {
            parts.memory(m, bits, mode, 1, 0, false).ok()?
        }
        _ => return None,
    }
    Some(())
}

/// Encode a plain form exactly as the checked encoder would, or return
/// `None` to defer to it. The caller commits the bytes to its output.
#[inline]
pub(super) fn encode(i: &Instruction<'_>, ip: u64) -> Option<Bytes> {
    let code = i.code;
    let mods = i.modifiers;
    // Form IDs carrying APX, PPX, condition or sub-operation bits, keys
    // outside the two maps and other modifiers are not plain.
    if code >> 18 != 0 || mods & !MODIFIERS != 0 || !i.available {
        return None;
    }
    let p = &i.profile;
    // Dialects which reassign primary bytes or shadow the result are
    // decided by the general encoder.
    if check(*p).is_err()
        || p.extensions_2 & EARLY_16 != 0
        || p.extensions_hi & (KNC | cyrix::EXTENSIONS) != 0
    {
        return None;
    }
    let op = forms::key(code);
    let g = ((code >> 10) & 15) as u8;
    let size = ((code >> 14) & 15) as u8;
    let e = lookup(op, g)?;
    if !matches!(size, 1 | 2 | 4 | 8) {
        return None;
    }
    let name = i.mnemonic;
    if !name.is_empty()
        && !(core::ptr::eq(name.as_ptr(), e.name.as_ptr()) && name.len() == e.name.len())
        && name != e.name
    {
        return None;
    }
    let mode = p.mode;
    let flags = e.flags;
    let ops = &i.operands;
    let lock = mods & LOCK != 0;
    // Form validation, availability and memory checks of the general
    // encoder which apply to the plain forms.
    if lock && (flags & LOCKABLE == 0 || !matches!(ops[0], Operand::Mem(_)))
        || mode != 64 && (size == 8 || flags & LONG_ONLY != 0)
        || mode == 64 && flags & INVALID64 != 0
        || flags & CMOV != 0 && p.options != ALL_FEATURES && p.options & NO_CMOV != 0
        || flags & ADDRESS != 0 && !matches!(ops[1], Operand::Mem(_))
    {
        return None;
    }
    let (os, w) = if p.options & AMD_BRANCHES == 0 {
        let sizes = e.sizes[(mode / 32) as usize];
        if sizes[0] == size {
            (false, false)
        } else if sizes[1] == size {
            (true, false)
        } else if sizes[2] == size {
            (false, true)
        } else {
            return None;
        }
    } else {
        let width = |os, w| forms::profile_size(*p, op, g, os, w);
        if width(false, false) == size {
            (false, false)
        } else if width(true, false) == size {
            (true, false)
        } else if width(false, true) == size {
            (false, true)
        } else {
            return None;
        }
    };
    let bits = address_bits(*p, mods);
    let mut parts = Parts {
        reg: if g != forms::NONE { g } else { 0 },
        ..Parts::default()
    };
    let mut imm = (0u64, 0u8);
    let mut branch = None;
    let count = match e.layout {
        Layout::Empty => 0,
        Layout::Embedded => {
            parts.base = parts.register(ops[0], size).ok()?;
            1
        }
        Layout::EmbeddedImm => {
            parts.base = parts.register(ops[0], size).ok()?;
            imm = unsigned(ops[1], size)?;
            2
        }
        Layout::AccImm => {
            if ops[0] != Register::field(0, size, false).operand() {
                return None;
            }
            imm = immediate(ops[1], size)?;
            2
        }
        Layout::Immediate => {
            imm = immediate(ops[0], size)?;
            1
        }
        Layout::SignedByte => {
            imm = signed(ops[0], 1)?;
            1
        }
        Layout::UnsignedWord => {
            imm = unsigned(ops[0], 2)?;
            1
        }
        Layout::Relative => {
            let Operand::Target(t) = ops[0] else {
                return None;
            };
            branch = Some(t);
            imm.1 = size;
            1
        }
        Layout::Rm => {
            rm(&mut parts, ops[0], size, bits, mode)?;
            1
        }
        Layout::RmReg => {
            rm(&mut parts, ops[0], size, bits, mode)?;
            parts.reg = parts.register(ops[1], size).ok()?;
            2
        }
        Layout::RegRm | Layout::RegRmByte | Layout::RegRmWord | Layout::RegRmDword => {
            parts.reg = parts.register(ops[0], size).ok()?;
            let n = match e.layout {
                Layout::RegRmByte => 1,
                Layout::RegRmWord => 2,
                Layout::RegRmDword => size.min(4),
                _ => size,
            };
            rm(&mut parts, ops[1], n, bits, mode)?;
            2
        }
        Layout::RegRmImm | Layout::RegRmSigned => {
            parts.reg = parts.register(ops[0], size).ok()?;
            rm(&mut parts, ops[1], size, bits, mode)?;
            imm = if e.layout == Layout::RegRmImm {
                immediate(ops[2], size)?
            } else {
                signed(ops[2], 1)?
            };
            3
        }
        Layout::RmImm | Layout::RmSigned | Layout::RmByte => {
            rm(&mut parts, ops[0], size, bits, mode)?;
            imm = match e.layout {
                Layout::RmImm => immediate(ops[1], size)?,
                Layout::RmSigned => signed(ops[1], 1)?,
                _ => unsigned(ops[1], 1)?,
            };
            2
        }
        Layout::RmOne | Layout::RmCl => {
            rm(&mut parts, ops[0], size, bits, mode)?;
            let fixed = if e.layout == Layout::RmOne {
                Operand::Imm(1)
            } else {
                Register::CL.operand()
            };
            if ops[1] != fixed {
                return None;
            }
            2
        }
    };
    if ops[count..].iter().any(|a| *a != Operand::None) {
        return None;
    }
    let seg = ((mods & SEGMENT_MASK) >> 8) as u8;
    if seg != 0 && !matches!(seg, 0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65) {
        return None;
    }
    let (r, x, base) = (parts.reg, parts.index, parts.base);
    let ext = (r | x | base) >= 8 || w || parts.low_byte;
    if ext && (mode != 64 || parts.high_byte) || (r | x | base) >= 16 {
        return None;
    }
    // Write each optional byte and advance past it only when present.
    // At most nine bytes precede the displacement, and the buffer has
    // room for a full eight-byte store after the last of them.
    let mut b = Bytes::default();
    let buf = &mut b.buf;
    let mut at = 0;
    buf[at] = 0xf0;
    at += usize::from(lock);
    buf[at] = seg;
    at += usize::from(seg != 0);
    buf[at] = 0x66;
    at += usize::from(os);
    buf[at] = 0x67;
    at += usize::from(mods & ADDR_OVERRIDE != 0);
    buf[at] = 0x40 | (u8::from(w) << 3) | ((r & 8) >> 1) | ((x & 8) >> 2) | ((base & 8) >> 3);
    at += usize::from(ext);
    buf[at] = 0x0f;
    at += usize::from(flags & ESCAPE != 0);
    let plus = if flags & EMBEDDED != 0 { base & 7 } else { 0 };
    buf[at] = op as u8 | plus;
    at += 1;
    buf[at] = parts.modrm | ((r & 7) << 3);
    at += usize::from(e.layout.modrm());
    buf[at] = parts.sib.unwrap_or(0);
    at += usize::from(parts.sib.is_some());
    let next = ip.wrapping_add(at as u64 + u64::from(parts.disp_len) + u64::from(imm.1));
    if let Some(target) = parts.pc {
        parts.disp = delta(target, next, bits, 4).ok()?
    }
    if let Some(target) = branch {
        imm.0 = delta(target, next, relative_target_bits(i, imm.1), imm.1).ok()? as u64
    }
    buf[at..at + 8].copy_from_slice(&(parts.disp as u64).to_le_bytes());
    at += usize::from(parts.disp_len);
    buf[at..at + 8].copy_from_slice(&imm.0.to_le_bytes());
    at += usize::from(imm.1);
    // The general encoder fails on a sixteenth byte.
    if at > 15 {
        return None;
    }
    b.len = at;
    Some(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The table reproduces the general form, size and flow rules.
    #[test]
    fn table_matches_forms() {
        let mut checked = 0;
        for op in 0..PRIMARY as u16 {
            for g in 0..=forms::NONE {
                let Some(e) = lookup(op, g) else {
                    continue;
                };
                for (m, mode) in [16u32, 32, 64].into_iter().enumerate() {
                    let p = Profile::new(Target::X86, mode);
                    for (k, (os, w)) in [(false, false), (true, false), (false, true)]
                        .into_iter()
                        .enumerate()
                    {
                        assert_eq!(
                            e.sizes[m][k],
                            forms::profile_size(p, op, g, os, w),
                            "{op:#x}/{g} mode {mode}"
                        );
                    }
                    assert_eq!(
                        e.flags & INVALID64 != 0 && mode == 64,
                        forms::invalid_mode(p, op),
                        "{op:#x}"
                    );
                    for size in [1, 2, 4, 8] {
                        for (n, slot) in e.layout.slots(size).into_iter().enumerate() {
                            if let Slot::Rm(n) = slot {
                                let f = forms::form(op, g, size, 64, 0, 0).unwrap();
                                for mods in [0, LOCK, ADDR_OVERRIDE, SEGMENT_MASK] {
                                    assert_eq!(f.memory_size(n, mods), n, "{op:#x}/{g}");
                                    assert_eq!(f.disp8_scale(n), 1);
                                }
                            }
                            let _ = n;
                        }
                        for addr in [16, 32, 64] {
                            let f = forms::form(op, g, size, addr, 0, 0).unwrap();
                            assert_eq!(f.name, e.name, "{op:#x}/{g}");
                            assert!(f.slots == e.layout.slots(size), "{op:#x}/{g}");
                            assert_eq!(f.subop, 0);
                            assert_eq!(f.modrm(), e.layout.modrm(), "{op:#x}/{g}");
                            assert_eq!(f.memory_size(size, 0), size, "{op:#x}/{g}");
                            assert_eq!(f.memory_bits(size), u16::from(size) * 8);
                            assert_eq!(f.disp8_scale(size), 1);
                            assert!(!f.is_evex_vector());
                            checked += 1;
                        }
                    }
                }
            }
        }
        assert!(checked > 0);
    }
}
