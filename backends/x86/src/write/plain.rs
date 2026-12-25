//! Direct encoding of the plain integer forms of the primary and 0F maps
//! and of the legacy SSE forms of map 0F with XMM operands.
//!
//! These recipes have no opcode map selector, vector payload or feature
//! requirement. The table holds the result of the ordinary explicit
//! rules for each opcode and group or mandatory prefix, evaluated at
//! compile time: the recipe name and operand layout, the LOCK policy, the
//! operand size selected by 66h or REX.W in each mode and the memory width.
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
    /// For SSE: RegRm loads, RmReg stores and RegRmImm takes an imm8.
    layout: Layout,
    flags: u16,
    /// SSE memory operand width in bytes.
    memory: u8,
    /// By mode (16, 32, 64), the selector (none, 66h, REX.W) that gives
    /// each operand size without `AMD_BRANCHES`, from the sizes that
    /// `forms::profile_size` computes: see [`select`].
    select: [u8; 3],
}

/// `forms::lockable` holds for the name.
const LOCKABLE: u16 = 1;
/// Reserved in 64-bit mode, as `forms::invalid_mode` reports.
const INVALID64: u16 = 2;
/// Requires 64-bit mode (MOVSXD).
const LONG_ONLY: u16 = 4;
/// CMOVcc, which `NO_CMOV` excludes.
const CMOV: u16 = 8;
/// LEA, which requires a memory source.
const ADDRESS: u16 = 16;
/// 0F map.
const ESCAPE: u16 = 32;
/// The low opcode bits hold a register.
const EMBEDDED: u16 = 64;
/// A legacy SSE recipe. Its group is the mandatory prefix.
const VECTOR: u16 = 128;
/// The wide NOP of the hint space, which a forced reserved-NOP profile
/// reads as a reserved NOP instead.
const WIDE_NOP: u16 = 256;
/// A packed record of this entry's key is named by the entry: `Inst::
/// mnemonic` gives the entry's name in every mode and with every modifier
/// the direct path accepts. Its name needs no comparison.
const NAMED: u16 = 512;

const MISS: Option<Entry> = None;
const PRIMARY: usize = 0x200;
/// Opcodes whose form group is the ModRM.reg field: the grouped opcodes
/// and the hint space's wide NOP, which is group 0.
const fn grouped(op: u16) -> bool {
    forms::grouped(op) || op == 0x11f
}

/// Grouped opcodes of the two maps, each with eight entries after PRIMARY.
const GROUPS: usize = {
    let mut n = 0;
    let mut op = 0;
    while op < PRIMARY {
        n += grouped(op as u16) as usize;
        op += 1;
    }
    n
};
const CAPACITY: usize = PRIMARY + GROUPS * 8;
/// Legacy SSE keys follow, by opcode byte and mandatory prefix.
const KEYS: usize = CAPACITY + 256 * 4;

const fn size(mode: u32, op: u16, g: u8, os: bool, w: bool) -> u8 {
    match forms::branch_size(&Profile::new(Target::X86, mode), op, g, os, w) {
        Some(s) => s,
        None => forms::integer_size(mode, op, g, os, w),
    }
}

const fn flag(set: bool, bit: u16) -> u16 {
    if set { bit } else { 0 }
}

/// The selector that gives each operand size 1, 2, 4 and 8, two bits per
/// size in that order: 1 for none, 2 for 66h, 3 for REX.W, 0 when none
/// does. The first selector producing the size wins, as in Parts::prefix.
const fn select(sizes: [u8; 3]) -> u8 {
    let mut out = 0;
    let mut k = 0;
    while k < 4 {
        let size = 1 << k;
        let selector = if sizes[0] == size {
            1
        } else if sizes[1] == size {
            2
        } else if sizes[2] == size {
            3
        } else {
            0
        };
        out |= selector << (2 * k);
        k += 1;
    }
    out
}

/// The plain opcodes `forms::invalid_mode` reserves in long mode.
const fn invalid64(op: u16) -> bool {
    matches!(op, 0x82)
}

const fn entry(op: u16, g: u8) -> Option<Entry> {
    // UD2 belongs to the system family, which `forms::form` reaches before
    // the plain recipes, with the same name, layout and size. The hint
    // space builds the wide NOP from the same plain layout, and validates
    // it with the profile check below. JCXZ, JECXZ and JRCXZ share opcode
    // E3 and take their name from the address size, which the single
    // recipe name cannot express.
    if op == 0xe3 {
        return None;
    }
    let Some((name, layout)) = recipe(op, g, 0) else {
        return None;
    };
    let modes = [16, 32, 64];
    let mut selectors = [0; 3];
    let mut m = 0;
    while m < 3 {
        selectors[m] = select([
            size(modes[m], op, g, false, false),
            size(modes[m], op, g, true, false),
            size(modes[m], op, g, false, true),
        ]);
        m += 1;
    }
    Some(Entry {
        name,
        layout,
        memory: 0,
        select: selectors,
        flags: flag(forms::lockable(name), LOCKABLE)
            | flag(invalid64(op), INVALID64)
            | flag(op == 0x63, LONG_ONLY)
            | flag(matches!(op, 0x140..=0x14f), CMOV)
            | flag(op == 0x8d, ADDRESS)
            | flag(op >= 0x100, ESCAPE)
            | flag(forms::embedded(op), EMBEDDED)
            | flag(op == 0x11f, WIDE_NOP)
            // As `Inst::mnemonic`, which takes these names from the
            // recipe except where the mode or address size selects them.
            | flag(!matches!(op, 0x40 | 0x48 | 0xe0..=0xe3), NAMED),
    })
}

/// `Form::memory_size` of a legacy SSE recipe with XMM registers: half
/// the register for the widening conversions, a scalar for the scalar forms.
const fn vector_memory(b: u8, pp: u8) -> u8 {
    if matches!((b, pp), (0x5a, 0) | (0xe6, 2)) {
        8
    } else if matches!(b, 0x2e | 0x2f)
        || pp >= 2 && matches!(b, 0x10 | 0x11 | 0x51..=0x53 | 0x58..=0x5a | 0x5c..=0x5f)
    {
        if pp & 1 == 0 { 4 } else { 8 }
    } else {
        16
    }
}

/// The legacy SSE recipe for opcode byte `b` and mandatory prefix `pp`,
/// if it takes an XMM register and an XMM register or memory operand,
/// optionally followed by an imm8. Other 0F forms reach `simd0f`.
const fn vector_entry(b: u8, pp: u8) -> Option<Entry> {
    // The routing test checks that `forms::form` reaches the same recipe.
    if !vector::opcode(b) {
        return None;
    }
    let Ok(f) = vector::basic_recipe(0x200 | b as u16, pp, 16, false) else {
        return None;
    };
    let layout = match f.slots {
        [Slot::Reg(16), Slot::Rm(16), Slot::Empty] => Layout::RegRm,
        [Slot::Rm(16), Slot::Reg(16), Slot::Empty] => Layout::RmReg,
        [Slot::Reg(16), Slot::Rm(16), Slot::Unsigned(1)] => Layout::RegRmImm,
        _ => return None,
    };
    // `Inst::mnemonic` names these forms by their key alone; the tests
    // check that the name is the recipe's.
    Some(Entry {
        name: f.name,
        layout,
        flags: VECTOR | ESCAPE | NAMED,
        memory: vector_memory(b, pp),
        select: [0; 3],
    })
}

/// Opcode keys below PRIMARY. A grouped key holds the index of its first
/// group entry, plus GROUPED.
const GROUPED: u16 = 0x8000;
static INDEX: [u16; PRIMARY] = {
    let mut index = [0; PRIMARY];
    let mut base = PRIMARY;
    let mut op = 0;
    while op < PRIMARY {
        if grouped(op as u16) {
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

/// Every key's entry. Only the dense tables below reach the binary.
#[allow(clippy::large_const_arrays)]
const ALL: [Option<Entry>; KEYS] = {
    let mut entries = [MISS; KEYS];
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
    let mut key = 0;
    while key < 256 * 4 {
        entries[CAPACITY + key] = vector_entry((key >> 2) as u8, (key & 3) as u8);
        key += 1;
    }
    entries
};
const COUNT: usize = {
    let mut n = 0;
    let mut k = 0;
    while k < KEYS {
        n += ALL[k].is_some() as usize;
        k += 1;
    }
    n
};
/// One plus the position in ENTRIES of each key's entry, or zero.
static SLOTS: [u16; KEYS] = {
    let mut slots = [0; KEYS];
    let mut n = 0;
    let mut k = 0;
    while k < KEYS {
        if ALL[k].is_some() {
            n += 1;
            slots[k] = n;
        }
        k += 1;
    }
    slots
};
static ENTRIES: [Entry; COUNT] = {
    let mut entries = [Entry {
        name: "",
        layout: Layout::Empty,
        flags: 0,
        memory: 0,
        select: [0; 3],
    }; COUNT];
    let mut n = 0;
    let mut k = 0;
    while k < KEYS {
        if let Some(e) = ALL[k] {
            entries[n] = e;
            n += 1;
        }
        k += 1;
    }
    entries
};

#[inline(always)]
fn lookup(op: u16, g: u8) -> Option<&'static Entry> {
    let key = if let Some(&k) = INDEX.get(usize::from(op)) {
        if k & GROUPED != 0 {
            if g >= 8 {
                return None;
            }
            usize::from(k & !GROUPED) + usize::from(g)
        } else {
            if g != forms::NONE {
                return None;
            }
            usize::from(k)
        }
    } else {
        if op >= 0x300 || g >= 4 {
            return None;
        }
        CAPACITY + (usize::from(op & 0xff) << 2 | usize::from(g))
    };
    let n = usize::from(SLOTS[key]);
    if n == 0 { None } else { Some(&ENTRIES[n - 1]) }
}

/// Modifiers this path encodes. Everything else uses the general encoder.
const MODIFIERS: u64 = LOCK | ADDR_OVERRIDE | SEGMENT_MASK;

/// String equality with overlapping word loads instead of a memcmp call.
/// Decoded mnemonics are separate copies of the recipe names.
#[inline(always)]
fn same_name(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let n = a.len();
    if n != b.len() {
        return false;
    }
    // A record expanded from a packed one names its plain form with the
    // recipe's own string.
    if core::ptr::eq(a, b) {
        return true;
    }
    if n > 16 {
        a == b
    } else if n >= 8 {
        let word = |s: &[u8], k: usize| {
            let mut w = [0; 8];
            w.copy_from_slice(&s[k..k + 8]);
            u64::from_le_bytes(w)
        };
        word(a, 0) == word(b, 0) && word(a, n - 8) == word(b, n - 8)
    } else if n >= 4 {
        let word = |s: &[u8], k: usize| {
            let mut w = [0; 4];
            w.copy_from_slice(&s[k..k + 4]);
            u32::from_le_bytes(w)
        };
        word(a, 0) == word(b, 0) && word(a, n - 4) == word(b, n - 4)
    } else {
        n == 0 || a[0] == b[0] && a[n / 2] == b[n / 2] && a[n - 1] == b[n - 1]
    }
}

/// The general register numbered zero with `size` bytes.
#[inline(always)]
const fn accumulator(size: u8) -> u16 {
    1 + 32 * size.trailing_zeros() as u16
}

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
        Operand::Mem(m) if m.width == u16::from(n) * 8 => parts.memory_plain(m, bits, mode)?,
        _ => return None,
    }
    Some(())
}

/// What the direct path reads from a record: the general `Instruction`
/// or a packed `Inst` with its encoding profile.
pub(super) trait Record {
    fn code(&self) -> u32;
    fn modifiers(&self) -> u64;
    fn available(&self) -> bool;
    /// Explicit operand `n`, below 5.
    fn operand(&self, n: usize) -> Operand<'_>;
    /// Whether an operand follows the first `count`.
    fn more(&self, count: usize) -> bool;
    /// Whether the mnemonic is empty or names the entry. `packed` tells
    /// that a packed record of the key is always named by the entry.
    fn named(&self, name: &str, packed: bool) -> bool;
}

impl Record for Instruction<'_> {
    #[inline(always)]
    fn code(&self) -> u32 {
        self.code
    }
    #[inline(always)]
    fn modifiers(&self) -> u64 {
        self.modifiers
    }
    #[inline(always)]
    fn available(&self) -> bool {
        self.available
    }
    #[inline(always)]
    fn operand(&self, n: usize) -> Operand<'_> {
        self.operands[n]
    }
    #[inline(always)]
    fn more(&self, count: usize) -> bool {
        self.operands[count..]
            .iter()
            .any(|a| !matches!(a, Operand::None))
    }
    #[inline(always)]
    fn named(&self, name: &str, _: bool) -> bool {
        self.mnemonic.is_empty() || same_name(self.mnemonic, name)
    }
}

impl Record for Inst {
    #[inline(always)]
    fn code(&self) -> u32 {
        Inst::code(self)
    }
    #[inline(always)]
    fn modifiers(&self) -> u64 {
        Inst::modifiers(self)
    }
    #[inline(always)]
    fn available(&self) -> bool {
        self.is_available()
    }
    /// As `Inst::operand`, from the scalar accessors.
    #[inline(always)]
    fn operand(&self, n: usize) -> Operand<'_> {
        match self.op_kind(n) {
            OpKind::None => Operand::None,
            OpKind::Register => Operand::Reg(self.op_register(n)),
            OpKind::Index => Operand::Index(u32::from(self.op_register(n))),
            OpKind::Immediate => Operand::Imm(self.op_immediate(n)),
            OpKind::SignedImmediate => Operand::Signed(self.op_immediate(n) as i64),
            OpKind::Target => Operand::Target(self.branch_target().unwrap_or_default()),
            OpKind::Memory => Operand::Mem(Memory {
                base: self.memory_base(),
                index: self.memory_index(),
                scale: self.memory_scale(),
                displacement: self.memory_displacement(),
                width: self.memory_width(),
                target: self.memory_target(),
            }),
            OpKind::StringMemory => Operand::Mem(Memory {
                base: self.op_register(n),
                index: 0,
                scale: self.memory_scale(),
                displacement: 0,
                width: self.memory_width(),
                target: None,
            }),
        }
    }
    /// Kinds are contiguous, so the kind after the first `count` tells.
    #[inline(always)]
    fn more(&self, count: usize) -> bool {
        self.op_kind(count) != OpKind::None
    }
    /// A packed record's mnemonic is rebuilt from its form ID. Where the
    /// entry is `NAMED`, that name is the entry's: for plain forms both
    /// come from the plain recipe of the key, and for SSE forms the tests
    /// compare them.
    #[inline(always)]
    fn named(&self, name: &str, packed: bool) -> bool {
        if packed {
            return true;
        }
        let mnemonic = self.mnemonic();
        mnemonic.is_empty() || same_name(mnemonic, name)
    }
}

/// Whether the direct path can serve a profile at all. Dialects which
/// reassign primary bytes or shadow the result are decided by the general
/// encoder.
/// The default profile, which the general record carries on every call,
/// is compared whole first: a test checks that the rule serves it.
#[inline(always)]
pub(super) fn serves(p: &Profile) -> bool {
    *p == DEFAULT
        || check(*p).is_ok()
            && p.extensions_2 & (EARLY_16 | GENERATIONS) == 0
            && p.extensions_1 & (KNC | cyrix::EXTENSIONS) == 0
}

/// Encode a plain form exactly as the checked encoder would into `b`, or
/// return `None` to defer to it. The caller commits the bytes to its output.
/// The bytes live in the caller's frame: returning them by value cost a
/// copy that waited for their byte stores.
/// Out of line, so that a call to the general encoder does not also
/// carry this frame.
#[inline(never)]
pub(super) fn encode(i: &Instruction<'_>, ip: u64, b: &mut Bytes) -> Option<()> {
    if !serves(&i.profile) {
        return None;
    }
    encode_with(i, &i.profile, ip, b)
}

/// [`encode`] for a packed record under a profile that [`serves`] accepts.
#[inline(never)]
pub(super) fn encode_inst(i: &Inst, p: &Profile, ip: u64, b: &mut Bytes) -> Option<()> {
    if i.mode() != p.mode {
        return None;
    }
    encode_with(i, p, ip, b)
}

#[inline(always)]
fn encode_with<R: Record>(i: &R, p: &Profile, ip: u64, b: &mut Bytes) -> Option<()> {
    let code = i.code();
    let mods = i.modifiers();
    // Form IDs carrying APX, PPX, condition or sub-operation bits, keys
    // outside the two maps and other modifiers are not plain.
    if code >> 18 != 0 || mods & !MODIFIERS != 0 || !i.available() {
        return None;
    }
    let op = forms::key(code);
    let g = ((code >> 10) & 15) as u8;
    let size = ((code >> 14) & 15) as u8;
    let e = lookup(op, g)?;
    if !i.named(e.name, e.flags & NAMED != 0) {
        return None;
    }
    if e.flags & VECTOR != 0 {
        return vector(i, p, ip, e, b);
    }
    if !matches!(size, 1 | 2 | 4 | 8) {
        return None;
    }
    let mode = p.mode;
    let flags = e.flags;
    let ops = |n| i.operand(n);
    let lock = mods & LOCK != 0;
    // Form validation, availability and memory checks of the general
    // encoder which apply to the plain forms.
    if lock && (flags & LOCKABLE == 0 || !matches!(ops(0), Operand::Mem(_)))
        || mode != 64 && (size == 8 || flags & LONG_ONLY != 0)
        || mode == 64 && flags & INVALID64 != 0
        || flags & CMOV != 0 && p.options != ALL_FEATURES && p.options & NO_CMOV != 0
        || flags & ADDRESS != 0 && !matches!(ops(1), Operand::Mem(_))
        || flags & WIDE_NOP != 0 && p.extensions_1 & FORCE_RESERVED_NOP != 0
    {
        return None;
    }
    let (os, w) = if p.options & AMD_BRANCHES == 0 {
        // The first selector producing the size wins, as in Parts::prefix.
        let selector = (e.select[(mode / 32) as usize] >> (2 * size.trailing_zeros())) & 3;
        if selector == 0 {
            return None;
        }
        (selector == 2, selector == 3)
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
            parts.base = parts.register(ops(0), size).ok()?;
            1
        }
        Layout::EmbeddedImm => {
            parts.base = parts.register(ops(0), size).ok()?;
            imm = unsigned(ops(1), size)?;
            2
        }
        Layout::AccImm => {
            // AL, AX, EAX or RAX, as Register::field(0, size, false).
            if !matches!(ops(0), Operand::Reg(id) if id == accumulator(size)) {
                return None;
            }
            imm = immediate(ops(1), size)?;
            2
        }
        Layout::Immediate => {
            imm = immediate(ops(0), size)?;
            1
        }
        Layout::SignedByte => {
            imm = signed(ops(0), 1)?;
            1
        }
        Layout::UnsignedWord => {
            imm = unsigned(ops(0), 2)?;
            1
        }
        Layout::Relative => {
            let Operand::Target(t) = ops(0) else {
                return None;
            };
            branch = Some(t);
            imm.1 = size;
            1
        }
        Layout::Rm => {
            rm(&mut parts, ops(0), size, bits, mode)?;
            1
        }
        Layout::RmReg => {
            rm(&mut parts, ops(0), size, bits, mode)?;
            parts.reg = parts.register(ops(1), size).ok()?;
            2
        }
        Layout::RegRm | Layout::RegRmByte | Layout::RegRmWord | Layout::RegRmDword => {
            parts.reg = parts.register(ops(0), size).ok()?;
            let n = match e.layout {
                Layout::RegRmByte => 1,
                Layout::RegRmWord => 2,
                Layout::RegRmDword => size.min(4),
                _ => size,
            };
            rm(&mut parts, ops(1), n, bits, mode)?;
            2
        }
        Layout::RegRmImm | Layout::RegRmSigned => {
            parts.reg = parts.register(ops(0), size).ok()?;
            rm(&mut parts, ops(1), size, bits, mode)?;
            imm = if e.layout == Layout::RegRmImm {
                immediate(ops(2), size)?
            } else {
                signed(ops(2), 1)?
            };
            3
        }
        Layout::RmImm | Layout::RmSigned | Layout::RmByte => {
            rm(&mut parts, ops(0), size, bits, mode)?;
            imm = match e.layout {
                Layout::RmImm => immediate(ops(1), size)?,
                Layout::RmSigned => signed(ops(1), 1)?,
                _ => unsigned(ops(1), 1)?,
            };
            2
        }
        Layout::RmOne | Layout::RmCl => {
            rm(&mut parts, ops(0), size, bits, mode)?;
            let fixed = if e.layout == Layout::RmOne {
                matches!(ops(1), Operand::Imm(1))
            } else {
                matches!(ops(1), Operand::Reg(id) if id == Register::CL.id())
            };
            if !fixed {
                return None;
            }
            2
        }
    };
    if i.more(count) {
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
    // As relative_target_bits: no plain form is XBEGIN.
    if let Some(target) = branch {
        imm.0 = delta(target, next, branch_bits(*p, imm.1, mods), imm.1).ok()? as u64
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
    Some(())
}

/// Legacy SSE with XMM operands. The form group is the mandatory prefix,
/// which follows any 67h. LOCK is invalid on these forms.
#[inline(never)]
fn vector<R: Record>(i: &R, p: &Profile, ip: u64, e: &Entry, b: &mut Bytes) -> Option<()> {
    let code = i.code();
    let (op, g, tag) = (
        forms::key(code),
        ((code >> 10) & 15) as u8,
        ((code >> 14) & 15) as u8,
    );
    let mods = i.modifiers();
    // Historical profiles assign 0F 10 to 0F 13 to UMOV.
    if tag != forms::size_tag(16) || mods & LOCK != 0 || p.extensions_1 & HISTORICAL != 0 {
        return None;
    }
    let mode = p.mode;
    let bits = address_bits(*p, mods);
    let ops = |n| i.operand(n);
    let mut parts = Parts::default();
    let rm = |parts: &mut Parts, a: Operand<'_>| -> Option<()> {
        match a {
            Operand::Reg(_) => {
                parts.base = parts.register(a, 16).ok()?;
                parts.modrm = 0xc0 | (parts.base & 7);
            }
            Operand::Mem(m) if m.width == u16::from(e.memory) * 8 => {
                parts.memory_plain(m, bits, mode)?
            }
            _ => return None,
        }
        Some(())
    };
    let mut imm = (0u64, 0u8);
    let count = match e.layout {
        Layout::RmReg => {
            rm(&mut parts, ops(0))?;
            parts.reg = parts.register(ops(1), 16).ok()?;
            2
        }
        _ => {
            parts.reg = parts.register(ops(0), 16).ok()?;
            rm(&mut parts, ops(1))?;
            if e.layout == Layout::RegRmImm {
                imm = unsigned(ops(2), 1)?;
                3
            } else {
                2
            }
        }
    };
    if i.more(count) {
        return None;
    }
    let seg = ((mods & SEGMENT_MASK) >> 8) as u8;
    if seg != 0 && !matches!(seg, 0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65) {
        return None;
    }
    let (r, x, base) = (parts.reg, parts.index, parts.base);
    let ext = (r | x | base) >= 8;
    if ext && mode != 64 || (r | x | base) >= 16 {
        return None;
    }
    let buf = &mut b.buf;
    let mut at = 0;
    buf[at] = seg;
    at += usize::from(seg != 0);
    buf[at] = 0x67;
    at += usize::from(mods & ADDR_OVERRIDE != 0);
    buf[at] = [0, 0x66, 0xf3, 0xf2][usize::from(g & 3)];
    at += usize::from(g != 0);
    buf[at] = 0x40 | ((r & 8) >> 1) | ((x & 8) >> 2) | ((base & 8) >> 3);
    at += usize::from(ext);
    buf[at] = 0x0f;
    buf[at + 1] = op as u8;
    buf[at + 2] = parts.modrm | ((r & 7) << 3);
    at += 3;
    buf[at] = parts.sib.unwrap_or(0);
    at += usize::from(parts.sib.is_some());
    if let Some(target) = parts.pc {
        let next = ip.wrapping_add(at as u64 + u64::from(parts.disp_len) + u64::from(imm.1));
        parts.disp = delta(target, next, bits, 4).ok()?
    }
    buf[at..at + 8].copy_from_slice(&(parts.disp as u64).to_le_bytes());
    at += usize::from(parts.disp_len);
    buf[at] = imm.0 as u8;
    at += usize::from(imm.1);
    if at > 15 {
        return None;
    }
    b.len = at;
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The integer table reproduces the general form, size and memory rules.
    #[test]
    fn integer_table_matches_forms() {
        let mut checked = 0;
        for op in 0..PRIMARY as u16 {
            for g in 0..=forms::NONE {
                let Some(e) = lookup(op, g) else {
                    continue;
                };
                assert_eq!(e.flags & VECTOR, 0);
                for (m, mode) in [16u32, 32, 64].into_iter().enumerate() {
                    let p = Profile::new(Target::X86, mode);
                    let sizes = [(false, false), (true, false), (false, true)]
                        .map(|(os, w)| forms::profile_size(p, op, g, os, w));
                    assert_eq!(e.select[m], select(sizes), "{op:#x}/{g} mode {mode}");
                    assert_eq!(
                        e.flags & INVALID64 != 0 && mode == 64,
                        forms::invalid_mode(p, op),
                        "{op:#x}"
                    );
                    // The sizes this mode selects. The hint space accepts
                    // only these for the wide NOP.
                    for size in [1, 2, 4, 8].into_iter().filter(|s| sizes.contains(s)) {
                        for slot in e.layout.slots(size) {
                            if let Slot::Rm(n) = slot {
                                let f = forms::form(op, g, size, 64, 0, 0).unwrap();
                                for mods in [0, LOCK, ADDR_OVERRIDE, SEGMENT_MASK] {
                                    assert_eq!(f.memory_size(n, mods), n, "{op:#x}/{g}");
                                    assert_eq!(f.disp8_scale(n), 1);
                                }
                            }
                        }
                        for addr in [16, 32, 64] {
                            let f = forms::form(op, g, size, addr, 0, 0).unwrap();
                            assert_eq!(f.name, e.name, "{op:#x}/{g}");
                            assert!(f.slots == e.layout.slots(size), "{op:#x}/{g}");
                            assert_eq!(f.subop, 0);
                            assert_eq!(f.modrm(), e.layout.modrm(), "{op:#x}/{g}");
                            assert_eq!(f.memory_bits(size), u16::from(size) * 8);
                            assert!(!f.is_evex_vector());
                            checked += 1;
                        }
                    }
                }
            }
        }
        assert!(checked > 0);
    }

    /// The SSE entries reach the same recipe and memory width as the
    /// general rules, and no family rule of the general encoder applies.
    #[test]
    fn vector_table_matches_forms() {
        let mut checked = 0;
        for op in 0x200..0x300u16 {
            for g in 0..4 {
                let Some(e) = lookup(op, g) else {
                    continue;
                };
                assert_eq!(e.flags, VECTOR | ESCAPE | NAMED);
                let slots = match e.layout {
                    Layout::RegRm => [Slot::Reg(16), Slot::Rm(16), Slot::Empty],
                    Layout::RmReg => [Slot::Rm(16), Slot::Reg(16), Slot::Empty],
                    _ => [Slot::Reg(16), Slot::Rm(16), Slot::Unsigned(1)],
                };
                for addr in [16, 32, 64] {
                    let f = forms::form(op, g, 16, addr, 0, 0).unwrap();
                    assert_eq!(f.name, e.name, "{op:#x}/{g}");
                    assert!(f.slots == slots, "{op:#x}/{g}");
                    assert_eq!(f.subop, 0);
                    assert!(f.modrm());
                    for mods in [0, ADDR_OVERRIDE, SEGMENT_MASK] {
                        assert_eq!(f.memory_size(16, mods), e.memory, "{op:#x}/{g}");
                    }
                    assert_eq!(f.memory_bits(e.memory), u16::from(e.memory) * 8);
                    assert_eq!(f.disp8_scale(e.memory), 1);
                    assert_eq!(knc::index_size(f), 0);
                    assert!(!f.is_evex_vector() && !simd0f::applies(f));
                    assert!(vector::is_vector(op) && !vector::vex(op));
                    assert!(!mmx::shift(op) && !forms::embedded(op));
                    checked += 1;
                }
            }
        }
        assert!(checked > 100);
    }

    /// A packed record of a `NAMED` entry's key gives the entry's name in
    /// every mode and with every modifier the direct path accepts, so the
    /// direct path need not compare the rebuilt mnemonic.
    #[test]
    fn named_entries_name_packed_records() {
        let mut checked = 0;
        for op in 0..0x300u16 {
            for g in 0..=forms::NONE {
                let Some(e) = lookup(op, g) else {
                    continue;
                };
                if e.flags & NAMED == 0 {
                    continue;
                }
                for mode in [16, 32, 64] {
                    let p = Profile::new(Target::X86, mode);
                    for size in [1, 2, 4, 8, 16] {
                        let code = forms::form_key(op, g) | forms::size_bits(forms::size_tag(size));
                        // Only valid form IDs pack.
                        let Some(name) = form_name(p, code, 0) else {
                            continue;
                        };
                        let i = Instruction::new(p, 0x1000, &[], code, name);
                        let mut inst = Inst::from_instruction(&i).unwrap();
                        for mods in [0, LOCK, ADDR_OVERRIDE, LOCK | ADDR_OVERRIDE] {
                            for seg in [0, 0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65] {
                                inst.set_modifiers(mods | seg << 8);
                                assert_eq!(inst.mnemonic(), e.name, "{op:#x}/{g} {size} {mode}");
                                checked += 1;
                            }
                        }
                    }
                }
            }
        }
        assert!(checked > 10_000, "{checked}");
    }

    #[test]
    fn default_profile_is_served() {
        assert!(check(DEFAULT).is_ok());
        assert_eq!(DEFAULT.extensions_2 & (EARLY_16 | GENERATIONS), 0);
        assert_eq!(DEFAULT.extensions_1 & (KNC | cyrix::EXTENSIONS), 0);
    }

    #[test]
    fn same_name_matches_equality() {
        let names = [
            "",
            "a",
            "ab",
            "abc",
            "abd",
            "add",
            "adc",
            "mov",
            "movs",
            "movsx",
            "movsxd",
            "movzx",
            "cmovne",
            "cmovnbe",
            "punpcklbw",
            "punpcklwd",
            "punpckhqdq",
            "punpcklqdq",
            "cvttps2dq",
            "cvttpd2dq",
            "abcdefghijklmnop",
            "abcdefghijklmnoq",
            "abcdefghijklmnopq",
            "abcdefghijklmnopr",
            "xabcdefghijklmnop",
        ];
        for a in names {
            for b in names {
                assert_eq!(same_name(a, b), a == b, "{a} {b}");
            }
        }
        for e in ENTRIES.iter() {
            for f in ENTRIES.iter() {
                assert_eq!(same_name(e.name, f.name), e.name == f.name);
            }
        }
    }

    /// The packed record's scalar reads give `Inst::operand`.
    #[test]
    fn packed_operands_match() {
        let code: &[&[u8]] = &[
            &[0x48, 0x01, 0xc1],
            &[0x4a, 0x8b, 0x44, 0x8c, 0x80],
            &[0x48, 0x83, 0xc0, 0xf0],
            &[0xe8, 0x10, 0x00, 0x00, 0x00],
            &[0x48, 0x8d, 0x05, 0x10, 0x00, 0x00, 0x00],
            &[0x48, 0xa5],
            &[0xc8, 0x10, 0x00, 0x01],
            &[0xf3, 0x0f, 0x10, 0x05, 0x00, 0x01, 0x00, 0x00],
            &[0xc3],
        ];
        let d = CompactDecoder::new(DEFAULT).unwrap();
        for bytes in code {
            let inst = d.decode_inst(bytes, 0x1000, true).unwrap();
            for n in 0..5 {
                assert_eq!(Record::operand(&inst, n), inst.operand(n), "{bytes:x?} {n}");
            }
            let count = inst.operand_count();
            assert!((0..5).all(|c| Record::more(&inst, c) == (c < count)));
        }
    }

    #[test]
    fn accumulator_matches_field() {
        for size in [1, 2, 4, 8] {
            assert_eq!(accumulator(size), Register::field(0, size, false).id());
        }
    }

    /// xorshift64.
    struct Random(u64);
    impl Random {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn pick<T: Copy>(&mut self, items: &[T]) -> T {
            items[self.next() as usize % items.len()]
        }
    }

    fn register(r: &mut Random, bytes: u8) -> u16 {
        let index = (r.next() % 16) as u8;
        match bytes {
            16 => Register::xmm(index).unwrap().id(),
            1 if r.next().is_multiple_of(8) => Register::high8(index & 3).unwrap().id(),
            _ => Register::gpr(index, u16::from(bytes.max(1)) * 8).map_or(1, |r| r.id()),
        }
    }

    fn memory(r: &mut Random, width: u16, bits: u8) -> Operand<'static> {
        let addr = r.pick(&[bits, bits, bits, bits, bits, bits, 16, 32, 64]);
        let base = if r.next().is_multiple_of(6) {
            0
        } else {
            register(r, addr / 8)
        };
        let index = if r.next().is_multiple_of(3) {
            register(r, addr / 8)
        } else {
            0
        };
        Operand::Mem(Memory {
            base,
            index,
            scale: r.pick(&[0, 1, 1, 1, 2, 4, 8, 3]),
            displacement: r.pick(&[
                0,
                1,
                -1,
                0x7f,
                -0x80,
                0x80,
                0x1234,
                -0x8000_0000,
                0x1_0000_0000,
            ]),
            width: r.pick(&[width, width, width, width, width, width / 2, 0]),
            target: if r.next().is_multiple_of(8) {
                Some(r.next() & 0xffff_ffff)
            } else {
                None
            },
        })
    }

    fn immediate(r: &mut Random) -> Operand<'static> {
        let v = r.pick(&[
            0u64,
            1,
            0x7f,
            0x80,
            0xff,
            0x100,
            0x7fff,
            0xffff,
            0x8000_0000,
            u64::MAX,
        ]);
        if r.next().is_multiple_of(2) {
            Operand::Imm(v)
        } else {
            Operand::Signed(v as i64)
        }
    }

    /// Records shaped after each table entry, then randomly edited, encode
    /// identically through the public encoder and the general one alone.
    #[test]
    fn direct_path_matches_general_encoder() {
        let mut r = Random(0x9e37_79b9_7f4a_7c15);
        let profiles = [
            DEFAULT,
            DEFAULT,
            DEFAULT,
            Profile::new(Target::X86, 32).with_options(ALL_FEATURES & !APX),
            Profile::new(Target::X86, 32).with_options(ALL_FEATURES & !APX),
            Profile::new(Target::X86, 16).with_options(ALL_FEATURES & !APX),
            DEFAULT.with_options(ALL_FEATURES | STRICT_ENCODING),
            DEFAULT.with_options(ALL_FEATURES | AMD_BRANCHES),
            Profile::new(Target::X86, 64).with_options(NO_CMOV),
            DEFAULT.with_extensions_1(DEFAULT.extensions_1 | HISTORICAL | MPX),
            DEFAULT.with_extensions_1(DEFAULT.extensions_1 | FORCE_RESERVED_NOP),
            Profile::new(Target::X86, 16).with_extensions_2(EARLY_16),
        ];
        let (mut direct, mut accepted, mut packed) = (0, 0, 0);
        for (key, &n) in SLOTS.iter().enumerate() {
            let n = usize::from(n);
            if n == 0 {
                continue;
            }
            let e = &ENTRIES[n - 1];
            let (op, g) = if key >= CAPACITY {
                (
                    0x200 | ((key - CAPACITY) >> 2) as u16,
                    ((key - CAPACITY) & 3) as u8,
                )
            } else {
                (0..PRIMARY as u16)
                    .flat_map(|op| (0..=forms::NONE).map(move |g| (op, g)))
                    .find(|&(op, g)| lookup(op, g).is_some_and(|x| core::ptr::eq(x, e)))
                    .unwrap()
            };
            for _ in 0..400 {
                let p = r.pick(&profiles);
                let size = if e.flags & VECTOR != 0 {
                    16
                } else {
                    r.pick(&[1, 2, 4, 8])
                };
                let slots = if e.flags & VECTOR != 0 {
                    match e.layout {
                        Layout::RegRm => [Slot::Reg(16), Slot::Rm(16), Slot::Empty],
                        Layout::RmReg => [Slot::Rm(16), Slot::Reg(16), Slot::Empty],
                        _ => [Slot::Reg(16), Slot::Rm(16), Slot::Unsigned(1)],
                    }
                } else {
                    e.layout.slots(size)
                };
                let mut mods = r.pick(&[
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    LOCK,
                    ADDR_OVERRIDE,
                    0x2e00,
                    0x6400,
                    0x1200,
                    REX2,
                ]);
                if r.next().is_multiple_of(8) {
                    mods |= r.pick(&[LOCK, ADDR_OVERRIDE, 0x3e00, HINT_F3, REL_IP_OVERRIDE]);
                }
                let bits = address_bits(p, mods);
                let code = forms::form_key(op, g) | forms::size_bits(forms::size_tag(size));
                let mut i = Instruction::new(p, r.next() & 0xffff_ffff, &[], code, e.name);
                i.modifiers = mods;
                i.available = true;
                for (k, slot) in slots.into_iter().enumerate() {
                    i.operands[k] = match slot {
                        Slot::Reg(_) | Slot::Embedded => {
                            Operand::Reg(register(&mut r, n_or(slot, size)))
                        }
                        Slot::Rm(n) if r.next().is_multiple_of(2) => {
                            Operand::Reg(register(&mut r, n))
                        }
                        Slot::Rm(n) => {
                            let width = if e.flags & VECTOR != 0 { e.memory } else { n };
                            memory(&mut r, u16::from(width) * 8, bits)
                        }
                        Slot::Fixed(reg) => reg.operand(),
                        Slot::One => Operand::Imm(1),
                        Slot::Relative(_) => {
                            Operand::Target(i.ip.wrapping_add(r.pick(&[2, 0x80, 0x7fff_0000])))
                        }
                        Slot::Empty => break,
                        _ => immediate(&mut r),
                    };
                }
                match r.next() % 16 {
                    0 => i.operands[(r.next() % 5) as usize] = immediate(&mut r),
                    1 => {
                        i.operands[(r.next() % 5) as usize] = Operand::Reg((r.next() % 400) as u16)
                    }
                    2 => i.mnemonic = r.pick(&["", "add", "movaps"]),
                    3 => i.code ^= 1 << (r.next() % 32),
                    4 => i.available = false,
                    _ => {}
                }
                let ip = if r.next().is_multiple_of(4) {
                    r.next()
                } else {
                    i.ip
                };
                for cap in [15, 0] {
                    let (mut a, mut b) = ([0xccu8; 15], [0xccu8; 15]);
                    let x = super::super::encode(&i, ip, &mut a[..cap]);
                    let y = general(&i, ip, &mut b[..cap]);
                    assert_eq!(x, y, "{i:?}");
                    assert_eq!(a, b, "{i:?}");
                }
                direct += usize::from(encode(&i, ip, &mut Bytes::default()).is_some());
                accepted += usize::from(general(&i, ip, &mut [0; 15]).is_ok());
                // A packed copy encodes as its expansion does, under the
                // record's own profile and under the other profiles.
                if let Ok(inst) = Inst::from_instruction(&i) {
                    let q = r.pick(&profiles);
                    for profile in [p, q] {
                        for cap in [15, 0] {
                            let (mut a, mut b) = ([0xccu8; 15], [0xccu8; 15]);
                            let x = super::super::encode_inst(&inst, profile, ip, &mut a[..cap]);
                            if profile.mode != inst.mode() {
                                assert_eq!(x, Err(Error::Profile), "{inst:?} {profile:?}");
                                assert_eq!(a, [0xccu8; 15], "{inst:?} {profile:?}");
                                continue;
                            }
                            let expanded = inst.to_instruction(profile, &[]);
                            let y = super::super::encode(&expanded, ip, &mut b[..cap]);
                            assert_eq!(x, y, "{inst:?} {profile:?}");
                            assert_eq!(a, b, "{inst:?} {profile:?}");
                        }
                    }
                    packed += 1;
                }
            }
        }
        assert!(packed * 4 > direct, "{packed} packed of {direct} direct");
        // Profiles, modifiers and edits outside the direct path account
        // for most of the remaining accepted records.
        assert!(
            direct * 2 > accepted,
            "{direct} direct of {accepted} accepted"
        );
    }

    fn n_or(slot: Slot, size: u8) -> u8 {
        match slot {
            Slot::Reg(n) => n,
            Slot::Embedded => size,
            _ => 0,
        }
    }
}
