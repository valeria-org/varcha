//! Knights Corner VEX and MVEX. See Intel 327364-001, chapters 2 and 3.
use super::*;
use forms::{Form, Slot};
mod access;
mod ops;
pub(super) use access::effects;

/// Select Knights Corner's interpretation of overlapping VEX and 62h encodings.
pub const KNC: u64 = 1 << 28;
/// A 64-bit IMCI target. This identifies the encoding dialect, not a CPUID dump.
pub const KNIGHTS_CORNER: Profile = Profile::new(Target::X86, 64)
    .with_options(CX8 | CX16)
    .with_extensions(FXSR | CLFSH | MSR)
    .with_extensions_1(KNC);

const BASE: u16 = 0xd00;
pub(super) const SSS: u64 = 7 << 40;
pub(super) const E: u64 = 1 << 43;
pub(super) const BAD_FIELD: u64 = 1 << 44;
pub(super) const MODS: u64 = SSS | E;

pub(super) fn contains(op: u16) -> bool {
    (BASE..=BASE + 255).contains(&op)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Address {
    Either,
    MemoryOnly,
    RegisterOnly,
}
use Address::*;

#[derive(Clone, Copy)]
enum Tuple {
    Full,
    Half,
    Element,
    Four,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Control {
    Reserved,
    Ignored,
    Sae,
    Round,
}
use Control::*;

struct Recipe {
    name: &'static str,
    slots: [Slot; 3],
    size: u8,
    rm: Address,
    tuple: Tuple,
    conversions: u8,
    swizzles: u8,
    round: Control,
}

// Form.g holds pp, W and the VEX class bit. In the subopcode field
// store the map directly except where ModRM.reg or E selects a variant.
const fn map(byte: u8, g: u8, sub: u8) -> u8 {
    match (byte, g & 3) {
        (0x18, 0) | (0xae, 2 | 3) | (0x29, 2 | 3) => 1,
        (0x72, 1) if sub != 0 => 1,
        (0x72, 1) | (0xc6, 1) => 2,
        _ => sub,
    }
}
pub(super) fn grouped(byte: u8, g: u8, map: u8) -> bool {
    matches!(
        (map, byte, g & 3),
        (1, 0x18, 0) | (1, 0xae, 2 | 3) | (1, 0x72, 1) | (2, 0xc6, 1)
    )
}
fn nr(byte: u8, g: u8) -> bool {
    byte == 0x29 && matches!(g, 3 | 6)
}
fn recipe(op: u16, g: u8, sub: u8) -> Option<Recipe> {
    let byte = op as u8;
    if sub > 7 || g > 15 || !contains(op) || nr(byte, g) && !matches!(sub, 4 | 5) {
        return None;
    }
    if g & 8 != 0 {
        ops::vex(byte, g, sub)
    } else {
        ops::mvex(byte, g, sub)
    }
}

pub(super) fn form(op: u16, g: u8, size: u8, subop: u8) -> Result<Form> {
    let r = recipe(op, g, subop).ok_or(Error::Unsupported)?;
    if r.size != size {
        return Err(Error::Operand);
    }
    Ok(Form {
        op,
        g,
        subop,
        size,
        name: r.name,
        slots: r.slots,
    })
}

/// A checked operation selector. Names can refer to multiple directions,
/// data widths or prefix families. The selector preserves those distinctions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KncForm {
    byte: u8,
    g: u8,
    sub: u8,
}

impl KncForm {
    /// Form ID used in decoded records and by the native bindings.
    pub fn code(self) -> u32 {
        let r = self.recipe().unwrap();
        Form {
            op: BASE | u16::from(self.byte),
            g: self.g,
            subop: self.sub,
            size: r.size,
            name: r.name,
            slots: r.slots,
        }
        .id(0)
    }
    /// The selector for a Knights Corner form ID. `None` for IDs outside Knights
    /// Corner, unassigned fields and non-canonical IDs.
    pub fn from_code(code: u32) -> Option<Self> {
        let op = forms::key(code);
        if !contains(op) {
            return None;
        }
        let f = Self {
            byte: op as u8,
            g: ((code >> 10) & 15) as u8,
            sub: ((code >> 27) & 7) as u8,
        };
        f.recipe()?;
        (f.code() == code).then_some(f)
    }
    /// Iterate over the distinct machine forms, including the experimental
    /// selectors that have no published mnemonic.
    pub fn all() -> impl Iterator<Item = Self> {
        (0u16..32768).filter_map(|x| {
            let f = Self {
                byte: x as u8,
                g: ((x >> 8) & 15) as u8,
                sub: (x >> 12) as u8,
            };
            f.recipe().map(|_| f)
        })
    }
    /// The forms whose mnemonic equals `name`, compared without regard to ASCII case.
    pub fn named(name: &str) -> impl Iterator<Item = Self> + '_ {
        Self::all().filter(move |f| f.mnemonic().eq_ignore_ascii_case(name))
    }
    /// Mnemonic of the form. Unpublished experimental selectors are spelled `undoc`.
    pub fn mnemonic(self) -> &'static str {
        self.recipe().unwrap().name
    }
    /// The opcode byte within its map.
    pub const fn opcode(self) -> u8 {
        self.byte
    }
    /// Whether the form uses the MVEX prefix. Otherwise it uses VEX.
    pub const fn is_mvex(self) -> bool {
        self.g & 8 == 0
    }
    /// The opcode map number of the form.
    pub const fn opcode_map(self) -> u8 {
        map(self.byte, self.g, self.sub)
    }
    /// 0 = none, 1 = 66, 2 = F3, 3 = F2.
    pub const fn pp(self) -> u8 {
        self.g & 3
    }
    /// The W bit of the form.
    pub const fn w(self) -> bool {
        self.g & 4 != 0
    }
    // Two unpublished W1 encodings have a 32-bit tuple.
    pub(crate) fn wide_element(self) -> bool {
        self.w() && !matches!(self.byte, 0x94 | 0xce)
    }
    /// The ModRM.reg opcode extension of a grouped form, or `None` if the opcode has
    /// no group.
    pub fn group(self) -> Option<u8> {
        grouped(self.byte, self.g, self.opcode_map()).then_some(self.sub)
    }
    fn recipe(self) -> Option<Recipe> {
        recipe(BASE | u16::from(self.byte), self.g, self.sub)
    }
    // Exclude unpublished operations and cache hints. Half-width tuples
    // are 32-to-64 conversions with only eight destination mask bits.
    pub(crate) fn data_mask_lanes(self) -> Option<u16> {
        let r = self.recipe()?;
        if !self.is_mvex()
            || self.ignores_mask()
            || r.name == "undoc"
            || self.opcode_map() == 2 && self.byte == 0xc6
        {
            return None;
        }
        Some(if self.wide_element() || matches!(r.tuple, Tuple::Half) {
            8
        } else {
            16
        })
    }
    fn ignores_mask(self) -> bool {
        self.opcode_map() == 1 && (self.byte == 0x18 || self.byte == 0xae && self.sub == 7)
    }
    fn vsib(self) -> bool {
        self.opcode_map() == 2
            && matches!(
                self.byte,
                0x90 | 0x92 | 0xa0 | 0xa2 | 0xb0 | 0xb2 | 0xc0 | 0xc6
            )
    }
    /// Whether the form requires a writemask: the vector-indexed (VSIB) memory
    /// forms, and map 2 opcodes CC and CD (VADDSETSPS and VPADDSETSD).
    pub fn requires_mask(self) -> bool {
        self.vsib() || self.opcode_map() == 2 && matches!(self.byte, 0xcc | 0xcd)
    }
    fn eviction(self) -> bool {
        !self.ignores_mask() && !nr(self.byte, self.g)
    }
    fn mods(self, raw: u8) -> u64 {
        let mask = if self.ignores_mask() { 0 } else { raw & 7 };
        let e = if self.eviction() { raw & 0x80 } else { 0 };
        (u64::from(raw & 0x70 | e) << 36) | (u64::from(mask) << 16)
    }
    /// Build a value independent of the operand storage. VEX operations
    /// take the default options. E is implicit in the two no-read store forms.
    #[cfg(feature = "encode")]
    pub fn build(
        self,
        p: Profile,
        args: &[Operand<'_>],
        options: MvexOptions,
    ) -> Result<Instruction<'static>> {
        let r = self.recipe().ok_or(Error::Operand)?;
        let mods = options.encode(self, memory(args), r.round)?;
        construct::make_with_subop(
            p,
            BASE | u16::from(self.byte),
            self.g,
            r.size,
            mods,
            args,
            self.sub,
        )
    }
}
fn selector(f: Form) -> KncForm {
    KncForm {
        byte: f.op as u8,
        g: f.g,
        sub: f.subop,
    }
}
/// The Knights Corner selector of an instruction. `None` for other targets, for
/// forms outside Knights Corner, and when a nonempty mnemonic differs from the form's.
pub fn knc_form(i: &Instruction<'_>) -> Option<KncForm> {
    if i.profile.target != Target::X86 {
        return None;
    }
    let k = KncForm::from_code(i.code)?;
    (i.mnemonic.is_empty() || i.mnemonic == k.mnemonic()).then_some(k)
}

pub(super) fn decode(map: u8, byte: u8, mut g: u8, mr: u8, d: u8) -> Option<Form> {
    let group = mr >> 3 & 7;
    let sub = if grouped(byte, g, map) {
        if byte == 0x18 || byte == 0xae && group == 7 {
            g &= !4;
        }
        group
    } else if nr(byte, g) {
        4 + (d >> 7)
    } else if byte == 0x72 && map == 2 {
        0
    } else {
        map
    };
    let k = KncForm { byte, g, sub };
    if map != k.opcode_map() {
        return None;
    }
    let r = k.recipe()?;
    Some(Form {
        op: BASE | u16::from(byte),
        g,
        subop: sub,
        size: r.size,
        name: r.name,
        slots: r.slots,
    })
}
pub(super) fn fields(f: Form, r: &mut u8, dst: &mut u8, d: u8) -> u64 {
    let k = selector(f);
    let mut mods = if k.is_mvex() { k.mods(d) } else { 0 };
    if f.slots.contains(&Slot::Mask) && *r != 0 {
        mods |= BAD_FIELD;
        *r = 0;
    }
    if f.slots.contains(&Slot::VMask) {
        if *dst > 7 {
            mods |= BAD_FIELD;
            *dst &= 7;
        }
    } else if !f.slots.contains(&Slot::VSource) && *dst & if k.vsib() { 15 } else { 31 } != 0 {
        mods |= BAD_FIELD;
    }
    mods
}
pub(super) fn index_size(f: Form) -> u8 {
    if contains(f.op) {
        if selector(f).vsib() { 64 } else { 0 }
    } else {
        map2::index_size(f)
    }
}
#[cfg(feature = "encode")]
pub(super) fn vsib(op: u16, g: u8, sub: u8) -> bool {
    contains(op)
        && KncForm {
            byte: op as u8,
            g,
            sub,
        }
        .vsib()
}
pub(super) fn tail(f: Form) -> bool {
    matches!(f.op, 0xd03 | 0xd1e | 0xd1f | 0xdc2)
}
pub(super) fn branch(f: Form) -> bool {
    f.g == 8 && matches!(f.op, 0xd74 | 0xd75 | 0xd84 | 0xd85)
}
fn memory(args: &[Operand<'_>]) -> bool {
    args.iter().any(|a| matches!(a, Operand::Mem(_)))
}
fn sss(mods: u64) -> usize {
    ((mods & SSS) >> 40) as usize
}
pub(super) fn memory_size(f: Form, mods: u64) -> u8 {
    let k = selector(f);
    if !k.is_mvex() {
        return f.size;
    }
    let n = if k.wide_element() { 8 } else { 4 };
    let tuple = k.recipe().unwrap().tuple;
    let count = match tuple {
        Tuple::Full => 64 / n,
        Tuple::Half => 32 / n,
        Tuple::Four => 4,
        Tuple::Element => 1,
    };
    match sss(mods) {
        0 => n * count,
        1 | 2 if count <= 4 => 0,
        1 => n,
        2 => n * 4,
        4 | 5 => count,
        _ => 2 * count,
    }
}

pub(super) fn validate(f: Form, p: Profile, mods: u64) -> Result<()> {
    if p.mode != 64 || p.extensions_1 & KNC == 0 {
        return Err(Error::Profile);
    }
    let allowed = if f.g & 8 == 0 { MASK | MODS } else { 0 };
    if mods & !(allowed | SEGMENT_MASK | ADDR_OVERRIDE | BAD_FIELD) != 0 {
        return Err(Error::Invalid);
    }
    Ok(())
}
pub(super) fn check_memory(f: Form, args: &[Operand<'_>]) -> Result<()> {
    let r = selector(f).recipe().ok_or(Error::Operand)?;
    match (r.rm, memory(args)) {
        (MemoryOnly, false) | (RegisterOnly, true) => Err(Error::Invalid),
        _ => Ok(()),
    }
}
pub(super) fn invalid(i: &Instruction<'_>) -> bool {
    let Some(k) = knc_form(i) else {
        return false;
    };
    let mods = i.modifiers;
    if mods & BAD_FIELD != 0 {
        return true;
    }
    if !k.is_mvex() {
        return false;
    }
    if k.requires_mask() && mods & MASK == 0 || k.ignores_mask() && mods & MASK != 0 {
        return true;
    }
    if k.vsib()
        && matches!(k.byte, 0x90 | 0x92 | 0xb0 | 0xb2 | 0xc0)
        && let [Operand::Reg(z), Operand::Mem(m)] = i.operands()
        && *z == m.index
    {
        return true;
    }
    let r = k.recipe().unwrap();
    let s = sss(mods);
    if memory(i.operands()) {
        r.conversions & (1 << s) == 0 || mods & E != 0 && !k.eviction()
    } else if mods & E == 0 {
        r.swizzles & (1 << s) == 0
    } else {
        r.round == Reserved && s != 0
    }
}
#[cfg(feature = "encode")]
pub(super) fn prefix(f: Form, mods: u64, reg: bool) -> (u8, Option<u8>, Option<u8>) {
    let k = selector(f);
    let map = k.opcode_map();
    if !k.is_mvex() {
        return (map, k.group(), None);
    }
    let mut s = sss(mods) as u8;
    if reg && mods & E != 0 {
        s &= match k.recipe().unwrap().round {
            Round => 7,
            Sae => 4,
            _ => 0,
        };
    }
    let e = mods & E != 0 || nr(k.byte, k.g) && k.sub == 5;
    (
        map,
        k.group(),
        Some((u8::from(e) << 7) | (s << 4) | ((mods & MASK) >> 16) as u8),
    )
}
mod options;
pub use options::*;
