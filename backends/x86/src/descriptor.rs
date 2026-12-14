//! Selector, descriptor table and machine status word forms in 0F 00–01.
//! The selector is always 16 bits in memory. The encoded operand size can
//! still select a wider register or a different descriptor load layout.
use super::*;
use forms::{Form, Slot};

/// Memory and register forms of 0F 00 /0–/6 and 0F 01 /0–/7: descriptor tables,
/// selectors, the machine status word, RSTORSSP and INVLPG.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DescriptorOp {
    /// SLDT (0F 00 /0): store the LDTR selector.
    Sldt,
    /// STR (0F 00 /1): store the task register selector.
    Str,
    /// LLDT (0F 00 /2): load the LDTR from a selector.
    Lldt,
    /// LTR (0F 00 /3): load the task register from a selector.
    Ltr,
    /// VERR (0F 00 /4): verify that a segment is readable.
    Verr,
    /// VERW (0F 00 /5): verify that a segment is writable.
    Verw,
    /// LKGS (F2 0F 00 /6): load a GS selector, writing its descriptor base to the kernel GS
    /// base.
    Lkgs,
    /// SGDT (0F 01 /0): store the GDTR.
    Sgdt,
    /// SIDT (0F 01 /1): store the IDTR.
    Sidt,
    /// LGDT (0F 01 /2): load the GDTR.
    Lgdt,
    /// LIDT (0F 01 /3): load the IDTR.
    Lidt,
    /// SMSW (0F 01 /4): store the machine status word.
    Smsw,
    /// RSTORSSP (F3 0F 01 /5): restore the shadow stack pointer from a 64-bit token.
    Rstorssp,
    /// LMSW (0F 01 /6): load the machine status word.
    Lmsw,
    /// INVLPG (0F 01 /7): invalidate the TLB entries for a page.
    Invlpg,
}
use DescriptorOp::*;
impl DescriptorOp {
    /// Every operation, in declaration order.
    pub const ALL: [Self; 15] = [
        Sldt, Str, Lldt, Ltr, Verr, Verw, Lkgs, Sgdt, Sidt, Lgdt, Lidt, Smsw, Rstorssp, Lmsw,
        Invlpg,
    ];
    /// Canonical mnemonic.
    pub fn mnemonic(self) -> &'static str {
        match self {
            Sldt => "sldt",
            Str => "str",
            Lldt => "lldt",
            Ltr => "ltr",
            Verr => "verr",
            Verw => "verw",
            Lkgs => "lkgs",
            Sgdt => "sgdt",
            Sidt => "sidt",
            Lgdt => "lgdt",
            Lidt => "lidt",
            Smsw => "smsw",
            Rstorssp => "rstorssp",
            Lmsw => "lmsw",
            Invlpg => "invlpg",
        }
    }
    /// Whether the operation always requires ring zero: LLDT, LTR, LKGS, LGDT, LIDT, LMSW
    /// and INVLPG.
    pub fn requires_ring0(self) -> bool {
        matches!(self, Lldt | Ltr | Lkgs | Lgdt | Lidt | Lmsw | Invlpg)
    }
    /// Input register selectors consume only the low word even when the
    /// register field is decoded with a wider operand-size attribute.
    pub fn reads_selector(self) -> bool {
        matches!(self, Lldt | Ltr | Verr | Verw | Lkgs)
    }
    #[cfg(feature = "encode")]
    /// Build a checked instruction with its single operand. A register operand sets the
    /// operand width. Failures come from the shared form checks, for example
    /// `Error::Operand` for an operand that does not fit the form.
    pub fn build(self, p: Profile, operand: Operand<'_>) -> Result<Instruction<'static>> {
        self.build_with_size(p, operand, false)
    }
    #[cfg(feature = "encode")]
    pub(super) fn build_with_size(
        self,
        p: Profile,
        operand: Operand<'_>,
        alternate: bool,
    ) -> Result<Instruction<'static>> {
        let (op, g) = match self {
            Sldt => (0x100, 0),
            Str => (0x100, 1),
            Lldt => (0x100, 2),
            Ltr => (0x100, 3),
            Verr => (0x100, 4),
            Verw => (0x100, 5),
            Lkgs => (0x100, 6),
            Sgdt => (0x101, 0),
            Sidt => (0x101, 1),
            Lgdt => (0x101, 2),
            Lidt => (0x101, 3),
            Smsw => (0x101, 4),
            Rstorssp => (0x101, 5),
            Lmsw => (0x101, 6),
            Invlpg => (0x101, 7),
        };
        let mut size = size(p, op, g, alternate, false);
        if alternate && (!matches!(operand, Operand::Mem(_)) || !matches!(size, 2 | 4)) {
            return Err(Error::Operand);
        }
        if let Operand::Reg(id) = operand {
            let r = Register::from_id(id)?;
            size = (r.bits() / 8) as u8;
        }
        construct::make(p, op, g, size, 0, &[operand])
    }
}
pub(super) fn contains(op: u16, g: u8, subop: u8) -> bool {
    subop == 0 && matches!((op, g), (0x100, 0..=6) | (0x101, 0..=7))
}
pub(super) fn kind(op: u16, g: u8) -> DescriptorOp {
    DescriptorOp::ALL[usize::from(g) + if op == 0x101 { 7 } else { 0 }]
}
/// Classify an x86 form ID as a [`DescriptorOp`], independent of availability. Returns
/// `None` for other targets and forms.
pub fn descriptor_op(i: &Instruction<'_>) -> Option<DescriptorOp> {
    let op = forms::key(i.code);
    let g = ((i.code >> 10) & 15) as u8;
    (i.profile.target == Target::X86 && contains(op, g, ((i.code >> 27) & 7) as u8))
        .then(|| kind(op, g))
}
pub(super) fn size(p: Profile, op: u16, g: u8, os: bool, w: bool) -> u8 {
    match (op, g) {
        (0x101, 0..=3) if p.mode == 64 => 8,
        (0x101, 5) => 8,
        (0x101, 7) => 1,
        _ => forms::size(p.mode, op, g, os, w),
    }
}
pub(super) fn form(op: u16, g: u8, size: u8) -> Result<Form> {
    if !matches!(size, 1 | 2 | 4 | 8) {
        return Err(Error::Operand);
    }
    Ok(Form {
        op,
        g,
        subop: 0,
        size,
        name: kind(op, g).mnemonic(),
        slots: [Slot::Rm(size), Slot::Empty, Slot::Empty],
    })
}
pub(super) fn memory_size(f: Form) -> u8 {
    match (f.op, f.g) {
        (0x101, 0..=3) => {
            if f.size == 8 {
                10
            } else {
                6
            }
        }
        (0x101, 5) => 8,
        (0x101, 7) => 0,
        _ => 2,
    }
}
pub(super) fn memory_only(op: u16, g: u8) -> bool {
    op == 0x101 && matches!(g, 0..=3 | 5 | 7)
}
pub(super) fn validate(f: Form, p: Profile, mods: u64) -> Result<()> {
    if mods & !(REX2 | ADDR_OVERRIDE | SEGMENT_MASK) != 0 || p.mode != 64 && mods & REX2 != 0 {
        return Err(Error::Invalid);
    }
    let valid = match (f.op, f.g) {
        (0x101, 0..=3) if p.mode == 64 => f.size == 8,
        (0x101, 5) => f.size == 8,
        (0x101, 7) => f.size == 1,
        _ => matches!(f.size, 2 | 4) || f.size == 8 && p.mode == 64,
    };
    if !valid || f.op == 0x100 && f.g == 6 && p.mode != 64 && p.options & STRICT_ENCODING != 0 {
        return Err(Error::Invalid);
    }
    Ok(())
}
#[cfg(feature = "encode")]
pub(super) fn prefix(f: Form, mode: u32) -> (bool, u8, bool) {
    if matches!((f.op, f.g), (0x101, 0..=3)) && mode == 64 || (f.op, f.g) == (0x101, 7) {
        return (false, 0, false);
    }
    if (f.op, f.g) == (0x101, 5) {
        return (false, 0xf3, false);
    }
    let rep = if (f.op, f.g) == (0x100, 6) { 0xf2 } else { 0 };
    (
        f.size != 8 && ((mode == 16) != (f.size == 2)),
        rep,
        f.size == 8,
    )
}
pub(super) fn effects(op: DescriptorOp) -> Effects {
    let mut e = Effects::default();
    match op {
        Sldt | Str | Sgdt | Sidt | Smsw => e.writes = 1,
        Lldt | Ltr | Lkgs | Lgdt | Lidt | Lmsw => e.reads = 1,
        Verr | Verw => {
            e.reads = 1;
            e.written = ZF
        }
        Rstorssp => {
            e.reads = 1;
            e.writes = 1;
            e.written = CF;
            e.cleared = STATUS & !CF
        }
        Invlpg => {} // Computes a linear address without loading its contents.
    }
    e
}
