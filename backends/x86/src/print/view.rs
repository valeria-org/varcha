//! What the listing paths read from a record. The general record answers
//! directly. A packed record supplies its fields through the public
//! accessors and expands into a general record only for the rare rules
//! that inspect one.
use super::super::{DEFAULT, Inst, OpKind};
use core::ops::Deref;
use varcha_core::{Instruction, Memory, Operand, Profile, Target};

pub(super) trait View<'a> {
    /// The explicit operands, read once.
    type Ops<'s>: Deref<Target = [Operand<'a>]>
    where
        Self: 's;
    /// Run `f` on the general record. A packed record is expanded for
    /// the call, so keep this to rare rules.
    fn with_record<R>(&self, f: impl FnOnce(&Instruction<'a>) -> R) -> R;
    fn code(&self) -> u32;
    fn modifiers(&self) -> u64;
    fn mode(&self) -> u32;
    fn x86(&self) -> bool;
    fn mnemonic(&self) -> &'static str;
    /// Operand slot `n`, or `Operand::None` past the last slot.
    fn operand(&self, n: usize) -> Operand<'a>;
    /// Number of explicit operands.
    fn count(&self) -> usize;
    fn ops(&self) -> Self::Ops<'_>;
    /// Whether an unprefixed instruction takes a plain path: its form
    /// key, operation width and group.
    #[inline(always)]
    fn eligible(&self) -> Option<(u16, u16, u8)>
    where
        Self: Sized,
    {
        super::plain::eligible(self)
    }
    /// Whether every operand is a register, memory, an immediate or a
    /// target, as the plain path requires.
    #[inline(always)]
    fn plain_operands(&self) -> bool
    where
        Self: Sized,
    {
        self.ops().iter().all(|o| {
            matches!(
                o,
                Operand::Reg(_)
                    | Operand::Mem(_)
                    | Operand::Imm(_)
                    | Operand::Signed(_)
                    | Operand::Target(_)
            )
        })
    }
    /// Whether every operand is a register, memory with a one-digit
    /// scale, an immediate or a target, as the Fast path requires.
    #[inline(always)]
    fn fast_operands(&self) -> bool
    where
        Self: Sized,
    {
        let count = self.count();
        let listed = |o: Operand<'_>| match o {
            Operand::Reg(_) | Operand::Imm(_) | Operand::Signed(_) | Operand::Target(_) => true,
            // A scale is one decimal digit on every decoded record.
            Operand::Mem(m) => m.scale < 10,
            _ => false,
        };
        // Constant operand indices keep packed reads short.
        count < 1
            || listed(self.operand(0))
                && (count < 2
                    || listed(self.operand(1))
                        && (count < 3
                            || listed(self.operand(2))
                                && (count < 4
                                    || listed(self.operand(3))
                                        && (count < 5 || listed(self.operand(4))))))
    }
    /// The plain path's AT&T facts of this plain form, with its key and
    /// group. A general record runs every rule of `gas_suffix` on each
    /// call, so only its name facts are derived here.
    #[inline(always)]
    fn gas_facts(&self, _key: u16, _group: u8) -> u8
    where
        Self: Sized,
    {
        super::plain::facts::RULES | super::plain::name_facts(self.mnemonic().as_bytes())
    }
    /// Whether 64-bit register operands of this form are spelled as 32-bit.
    #[inline(always)]
    fn dword_alias(&self) -> bool
    where
        Self: Sized,
    {
        super::dword_alias(self.mnemonic())
    }
    /// Fast syntax keeps the memory width of this plain instruction.
    #[inline(always)]
    fn fast_width(&self, key: u16) -> bool
    where
        Self: Sized,
    {
        super::fast_width(self, key)
    }
    /// The mnemonic padded with zeros to sixteen bytes, when it fits.
    #[inline(always)]
    fn padded(&self) -> Option<[u8; 16]> {
        None
    }
    /// The operand kinds of a packed record, as `Inst::kinds`, which
    /// select its shape in one step. `None` for a general record.
    #[inline(always)]
    fn kinds(&self) -> Option<u32> {
        None
    }
    /// For a known shape of [kinds](View::kinds): the register in slot
    /// `slot`, which register operands fill in order.
    #[inline(always)]
    fn register(&self, slot: u32) -> u16 {
        let _ = slot;
        0
    }
    /// For a known shape: the first immediate, as its two's complement
    /// for a signed one.
    #[inline(always)]
    fn immediate(&self) -> u64 {
        0
    }
    /// For a known shape: the target of the target operand.
    #[inline(always)]
    fn target(&self) -> u64 {
        0
    }
    /// For a known shape: the memory operand.
    #[inline(always)]
    fn memory(&self) -> Memory {
        Memory::default()
    }
}

impl<'a> View<'a> for Instruction<'a> {
    type Ops<'s>
        = &'s [Operand<'a>]
    where
        Self: 's;
    #[inline(always)]
    fn with_record<R>(&self, f: impl FnOnce(&Instruction<'a>) -> R) -> R {
        f(self)
    }
    #[inline(always)]
    fn code(&self) -> u32 {
        self.code
    }
    #[inline(always)]
    fn modifiers(&self) -> u64 {
        self.modifiers
    }
    #[inline(always)]
    fn mode(&self) -> u32 {
        self.profile.mode
    }
    #[inline(always)]
    fn x86(&self) -> bool {
        self.profile.target == Target::X86
    }
    #[inline(always)]
    fn mnemonic(&self) -> &'static str {
        self.mnemonic
    }
    #[inline(always)]
    fn operand(&self, n: usize) -> Operand<'a> {
        self.operands.get(n).copied().unwrap_or_default()
    }
    #[inline(always)]
    fn count(&self) -> usize {
        self.operands().len()
    }
    #[inline(always)]
    fn ops(&self) -> &[Operand<'a>] {
        self.operands()
    }
}

/// The profile under which a packed record is listed: the default x86
/// profile in the record's own mode.
#[inline]
pub(super) fn profile(inst: &Inst) -> Profile {
    Profile {
        mode: inst.mode(),
        ..DEFAULT
    }
}

/// What a listing needs to know about a form beyond its operands.
#[derive(Clone, Copy)]
pub(super) struct Form {
    pub name: &'static str,
    /// The name padded with zeros to sixteen bytes, which Fast copies in
    /// one move, or zeros for a longer name.
    pub padded: [u8; 16],
    /// The plain-path key, width and group, or `None` for the general path.
    pub plain: Option<(u16, u16, u8)>,
    /// `fast_width` of a plain form, which depends on the form alone.
    pub fast_width: bool,
    /// The plain path's facts of a plain form.
    pub facts: u8,
}

impl Form {
    /// Look the form of `inst` up. Slow: the mnemonic is rebuilt.
    #[inline]
    pub fn of(inst: &Inst) -> Self {
        let name = inst.mnemonic();
        let bare = Form {
            name,
            padded: [0; 16],
            plain: None,
            fast_width: false,
            facts: 0,
        };
        let v = Packed {
            inst,
            source: &[],
            form: &bare,
        };
        let plain = super::plain::eligible(&v);
        let mut padded = [0; 16];
        if let Some(text) = padded.get_mut(..name.len()) {
            text.copy_from_slice(name.as_bytes());
        }
        Form {
            name,
            padded,
            plain,
            fast_width: plain.is_some_and(|(key, ..)| super::fast_width(&v, key)),
            facts: plain.map_or(0, |(key, _, group)| super::plain::facts(name, key, group)),
        }
    }
}

/// A packed record with its source bytes and form.
#[derive(Clone, Copy)]
pub(super) struct Packed<'r, 'a> {
    inst: &'r Inst,
    source: &'a [u8],
    form: &'r Form,
}

impl<'r, 'a> Packed<'r, 'a> {
    #[inline(always)]
    pub fn new(inst: &'r Inst, source: &'a [u8], form: &'r Form) -> Self {
        Self { inst, source, form }
    }
}

/// `Inst::to_instruction` with a known mnemonic.
#[inline(never)]
fn expand<'a>(inst: &Inst, source: &'a [u8], name: &'static str) -> Instruction<'a> {
    let bytes = &source[..source.len().min(inst.len())];
    let mut i = Instruction::new(profile(inst), inst.ip(), bytes, inst.code(), name);
    i.advance = inst.len() as u64;
    i.opcode_offset = inst.opcode_offset();
    i.operands = inst.operands();
    i.modifiers = inst.modifiers();
    i.flow = inst.flow();
    i.available = inst.is_available();
    i
}

/// `Inst::operand` from the scalar accessors, which inline into the
/// listing paths. `Inst::operand` itself stays out of line there, walks
/// the earlier kinds with a branch each and returns through memory.
#[inline(always)]
pub(super) fn operand<'a>(inst: &Inst, n: usize) -> Operand<'a> {
    match inst.op_kind(n) {
        OpKind::None => Operand::None,
        OpKind::Register => Operand::Reg(inst.op_register(n)),
        OpKind::Index => Operand::Index(u32::from(inst.op_register(n))),
        OpKind::Immediate => Operand::Imm(inst.op_immediate(n)),
        OpKind::SignedImmediate => Operand::Signed(inst.op_immediate(n) as i64),
        // A target kind always has its target.
        OpKind::Target => Operand::Target(inst.branch_target().unwrap_or_default()),
        OpKind::Memory => Operand::Mem(Memory {
            base: inst.memory_base(),
            index: inst.memory_index(),
            scale: inst.memory_scale(),
            displacement: inst.memory_displacement(),
            width: inst.memory_width(),
            target: inst.memory_target(),
        }),
        // The second string operand shares the first one's scale and width.
        OpKind::StringMemory => Operand::Mem(Memory {
            base: inst.op_register(n),
            index: 0,
            scale: inst.memory_scale(),
            displacement: 0,
            width: inst.memory_width(),
            target: None,
        }),
    }
}

/// Operands read from a packed record.
pub(super) struct Loaded<'a> {
    slots: [Operand<'a>; 5],
    len: usize,
}

impl<'a> Deref for Loaded<'a> {
    type Target = [Operand<'a>];
    #[inline(always)]
    fn deref(&self) -> &[Operand<'a>] {
        &self.slots[..self.len.min(5)]
    }
}

impl<'a> View<'a> for Packed<'_, 'a> {
    type Ops<'s>
        = Loaded<'a>
    where
        Self: 's;
    #[inline]
    fn with_record<R>(&self, f: impl FnOnce(&Instruction<'a>) -> R) -> R {
        f(&expand(self.inst, self.source, self.form.name))
    }
    #[inline(always)]
    fn code(&self) -> u32 {
        self.inst.code()
    }
    #[inline(always)]
    fn modifiers(&self) -> u64 {
        self.inst.modifiers()
    }
    #[inline(always)]
    fn mode(&self) -> u32 {
        self.inst.mode()
    }
    #[inline(always)]
    fn x86(&self) -> bool {
        true
    }
    #[inline(always)]
    fn mnemonic(&self) -> &'static str {
        self.form.name
    }
    #[inline(always)]
    fn operand(&self, n: usize) -> Operand<'a> {
        operand(self.inst, n)
    }
    #[inline(always)]
    fn count(&self) -> usize {
        self.inst.operand_count()
    }
    #[inline]
    fn ops(&self) -> Loaded<'a> {
        // Constant indices let each read skip the walk over earlier
        // operands, which makes this faster than `Inst::operands`.
        let len = self.count();
        let mut slots = [Operand::None; 5];
        if len > 0 {
            slots[0] = operand(self.inst, 0);
        }
        if len > 1 {
            slots[1] = operand(self.inst, 1);
        }
        if len > 2 {
            slots[2] = operand(self.inst, 2);
        }
        if len > 3 {
            slots[3] = operand(self.inst, 3);
        }
        if len > 4 {
            slots[4] = operand(self.inst, 4);
        }
        Loaded { slots, len }
    }
    #[inline(always)]
    fn eligible(&self) -> Option<(u16, u16, u8)> {
        self.form.plain
    }
    #[inline(always)]
    fn fast_width(&self, _: u16) -> bool {
        self.form.fast_width
    }
    #[inline(always)]
    fn gas_facts(&self, _: u16, _: u8) -> u8 {
        self.form.facts
    }
    #[inline(always)]
    fn dword_alias(&self) -> bool {
        self.form.facts & super::plain::facts::ALIAS != 0
    }
    /// Only an index operand is not listed: packed memory scales are 1,
    /// 2, 4 or 8. One test of all five kinds, without a branch per operand.
    #[inline(always)]
    fn fast_operands(&self) -> bool {
        let k = |n| self.inst.op_kind(n) == OpKind::Index;
        !(k(0) | k(1) | k(2) | k(3) | k(4))
    }
    /// As `fast_operands`: the second string operand is memory.
    #[inline(always)]
    fn plain_operands(&self) -> bool {
        self.fast_operands()
    }
    #[inline(always)]
    fn kinds(&self) -> Option<u32> {
        Some(self.inst.kinds())
    }
    #[inline(always)]
    fn padded(&self) -> Option<[u8; 16]> {
        (self.form.name.len() <= 16).then_some(self.form.padded)
    }
    #[inline(always)]
    fn register(&self, slot: u32) -> u16 {
        self.inst.register_slot(slot)
    }
    #[inline(always)]
    fn immediate(&self) -> u64 {
        self.inst.first_immediate()
    }
    #[inline(always)]
    fn target(&self) -> u64 {
        // A target kind always has its target.
        self.inst.branch_target().unwrap_or_default()
    }
    #[inline(always)]
    fn memory(&self) -> Memory {
        Memory {
            base: self.inst.memory_base(),
            index: self.inst.memory_index(),
            scale: self.inst.memory_scale(),
            displacement: self.inst.memory_displacement(),
            width: self.inst.memory_width(),
            target: self.inst.memory_target(),
        }
    }
}

#[derive(Clone, Copy)]
struct Entry {
    code: u32,
    /// Zero marks an empty entry. Valid modes are 16, 32 and 64.
    mode: u32,
    modifiers: u64,
    form: Form,
}

const EMPTY: Entry = Entry {
    code: 0,
    mode: 0,
    modifiers: 0,
    form: Form {
        name: "",
        padded: [0; 16],
        plain: None,
        fast_width: false,
        facts: 0,
    },
};

const SLOTS: usize = 1024;

/// Recently formatted forms. A packed record rebuilds its mnemonic from
/// the form ID, which takes longer than formatting a plain instruction.
/// Compiled code uses a few hundred forms, so a small direct-mapped table
/// answers almost every lookup.
#[derive(Clone)]
pub(super) struct Names([Entry; SLOTS]);

impl Names {
    pub const fn new() -> Self {
        Self([EMPTY; SLOTS])
    }
    #[inline(always)]
    pub fn get(&mut self, inst: &Inst) -> &Form {
        let (code, modifiers, mode) = (inst.code(), inst.modifiers(), inst.mode());
        let mix = code ^ (modifiers as u32) ^ ((modifiers >> 32) as u32) ^ mode;
        let slot = (mix.wrapping_mul(0x9e37_79b1) >> 22) as usize % SLOTS;
        let e = &mut self.0[slot];
        if !(e.code == code && e.modifiers == modifiers && e.mode == mode) {
            miss(e, inst);
        }
        &e.form
    }
}

#[cold]
#[inline(never)]
fn miss(e: &mut Entry, inst: &Inst) {
    *e = Entry {
        code: inst.code(),
        mode: inst.mode(),
        modifiers: inst.modifiers(),
        form: Form::of(inst),
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CompactDecoder;

    /// The scalar reads give `Inst::operand` for every operand shape.
    #[test]
    fn scalar_operands_match() {
        let code: &[&[u8]] = &[
            &[0x48, 0x01, 0xc1],
            &[0x48, 0x8b, 0x44, 0x24, 0x20],
            &[0x4a, 0x8b, 0x44, 0x8c, 0x80],
            &[0x48, 0x83, 0xc0, 0xf0],
            &[0x6a, 0xff],
            &[0xe8, 0x10, 0x00, 0x00, 0x00],
            &[0x48, 0x8d, 0x05, 0x10, 0x00, 0x00, 0x00],
            &[0xa4],
            &[0x48, 0xa5],
            &[0xc8, 0x10, 0x00, 0x01],
            &[0xc5, 0xf8, 0x58, 0xc1],
            &[0xf3, 0x0f, 0x10, 0x05, 0x00, 0x01, 0x00, 0x00],
            &[0x66, 0x0f, 0x3a, 0x0f, 0xc1, 0x08],
            &[0xc3],
        ];
        let d = CompactDecoder::new(DEFAULT).unwrap();
        for bytes in code {
            let inst = d.decode_inst(bytes, 0x1000, true).unwrap();
            for n in 0..6 {
                assert_eq!(operand(&inst, n), inst.operand(n), "{bytes:x?} {n}");
            }
        }
    }
}
