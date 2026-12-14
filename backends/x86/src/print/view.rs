//! What the listing paths read from a record. The general record answers
//! directly. A packed record supplies its fields through the public
//! accessors and expands into a general record only for the rare rules
//! that inspect one.
use super::super::{DEFAULT, Inst};
use core::ops::Deref;
use varcha_core::{Instruction, Operand, Profile, Target};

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
    /// Fast syntax keeps the memory width of this plain instruction.
    #[inline(always)]
    fn fast_width(&self, key: u16) -> bool
    where
        Self: Sized,
    {
        super::fast_width(self, key)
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
    /// The plain-path key, width and group, or `None` for the general path.
    pub plain: Option<(u16, u16, u8)>,
    /// `fast_width` of a plain form, which depends on the form alone.
    pub fast_width: bool,
}

impl Form {
    /// Look the form of `inst` up. Slow: the mnemonic is rebuilt.
    #[inline]
    pub fn of(inst: &Inst) -> Self {
        let name = inst.mnemonic();
        let bare = Form {
            name,
            plain: None,
            fast_width: false,
        };
        let v = Packed {
            inst,
            source: &[],
            form: &bare,
        };
        let plain = super::plain::eligible(&v);
        Form {
            name,
            plain,
            fast_width: plain.is_some_and(|(key, ..)| super::fast_width(&v, key)),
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
        self.inst.operand(n)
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
            slots[0] = self.inst.operand(0);
        }
        if len > 1 {
            slots[1] = self.inst.operand(1);
        }
        if len > 2 {
            slots[2] = self.inst.operand(2);
        }
        if len > 3 {
            slots[3] = self.inst.operand(3);
        }
        if len > 4 {
            slots[4] = self.inst.operand(4);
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
        plain: None,
        fast_width: false,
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
