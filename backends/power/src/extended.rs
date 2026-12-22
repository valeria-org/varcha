//! Decimal floating point, VSX binary quad precision and the accompanying
//! Book I control instructions. Select exact base spellings including Rc,
//! RO, EX and LK suffixes. See also the separate scalar binary FP catalog.
use super::*;

mod control;
mod floating;
use control::PNOP;
pub use control::special;

/// Register interpretation and operation class.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Family {
    /// Decimal floating-point (`DFP`) operation.
    Decimal = 1,
    /// VSX binary128 quad-precision operation.
    BinaryQuad = 2,
    /// Book I trap, service-call, branch-to-TAR, hash, or `pnop` control instruction.
    Control = 3,
}

/// Potential accesses. Bit n of a register mask represents register n.
/// VSR masks include FPR aliases in bits 0..31, VR aliases in bits 32..63.
/// A set bit in `pair_operands` refers to an operand slot.
/// The special masks use [special]. Runtime exceptions are not evaluated.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Info {
    /// Operation family classification.
    pub family: Family,
    /// Bitmask of operand slots addressing even/odd register pairs.
    pub pair_operands: u8,
    /// Whether the operation uses round-to-odd mode.
    pub round_to_odd: bool,
    /// Whether trapping depends on a runtime comparison or check.
    pub conditional_trap: bool,
    /// Whether a branch prediction or `BH` hint is reserved.
    pub reserved_hint: bool,
    /// Bitmask of potentially read FPRs (`f0..f31`).
    pub fpr_read: u32,
    /// Bitmask of potentially written FPRs (`f0..f31`).
    pub fpr_written: u32,
    /// Bitmask of potentially read VSRs (`vs0..vs63`).
    pub vsr_read: u64,
    /// Bitmask of potentially written VSRs (`vs0..vs63`).
    pub vsr_written: u64,
    /// Bitmask of potentially read `FPSCR` bits.
    pub fpscr_read: u64,
    /// Bitmask of potentially written `FPSCR` bits.
    pub fpscr_written: u64,
    /// Bitmask of `FPSCR` bits left undefined.
    pub fpscr_undefined: u64,
    /// Bits explicitly left undefined by SCV on entry into the service.
    pub ctr_undefined: u64,
    /// Bitmask of potentially read special registers (see [`special`]).
    pub special_read: u32,
    /// Bitmask of potentially written special registers (see [`special`]).
    pub special_written: u32,
}
impl Info {
    fn new(family: Family) -> Self {
        Self {
            family,
            pair_operands: 0,
            round_to_odd: false,
            conditional_trap: false,
            reserved_hint: false,
            fpr_read: 0,
            fpr_written: 0,
            vsr_read: 0,
            vsr_written: 0,
            fpscr_read: 0,
            fpscr_written: 0,
            fpscr_undefined: 0,
            ctr_undefined: 0,
            special_read: 0,
            special_written: 0,
        }
    }
}

/// Low 32 bits of the fixed fields and operand allocation. For PNOP
/// these masks describe the suffix. Its first word is the fixed ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Encoding {
    /// Mask of fixed opcode bits in the logical word.
    pub fixed_mask: u32,
    /// Expected value of bits selected by `fixed_mask`.
    pub fixed_bits: u32,
    /// Per-operand field bitmasks in the logical word.
    pub operand_masks: [u32; 4],
}

use super::fields::Field::{self, *};

#[derive(Clone, Copy)]
pub(super) struct Form {
    code: u32,
    name: &'static str,
    fields: &'static [Field],
    family: Family,
    base: Profile,
}
impl Form {
    fn encoding(self) -> Encoding {
        let mut operand_masks = [0; 4];
        let mut mask = u32::MAX;
        for (f, item) in self.fields.iter().zip(&mut operand_masks) {
            *item = f.mask();
            mask &= !*item;
        }
        Encoding {
            fixed_mask: mask,
            fixed_bits: self.code & mask,
            operand_masks,
        }
    }

    fn accepts(self, p: Profile) -> bool {
        fields::supports(p, self.base)
    }
    fn describe(self, i: &Instruction<'_>) -> Option<Info> {
        let mut info = Info::new(self.family);
        match self.family {
            Family::Control => control::details(i, &mut info)?,
            _ => floating::details(self, i, &mut info)?,
        }
        Some(info)
    }
}
const P8: Profile = PPC64.with_options(POWER8);
const P9: Profile = PPC64.with_options(POWER9);
const P10: Profile = PPC64.with_options(POWER10);

pub(super) fn lookup(w: u32) -> Option<Form> {
    match w >> 26 {
        59 | 63 if matches!((w >> 1) & 31, 2 | 3) => floating::decimal(w),
        63 if matches!((w >> 1) & 31, 4 | 5) => floating::quad(w),
        1 | 2 | 3 | 17 | 19 | 31 => control::form(w),
        _ => None,
    }
}

pub(super) fn decode(i: &mut Instruction<'_>, w: u32, f: Form) -> Result<()> {
    if !f.accepts(i.profile) {
        return Err(Error::Unsupported);
    }
    let e = f.encoding();
    if w & e.fixed_mask != e.fixed_bits {
        return Err(Error::Invalid);
    }
    i.code = f.code;
    i.mnemonic = f.name;
    for (&field, dst) in f.fields.iter().zip(&mut i.operands) {
        *dst = field.unpack(w)?;
    }
    if f.code == PNOP {
        i.modifiers |= PREFIXED;
    }
    if !control::permitted(f.code, w) || !floating::permitted(f, w) {
        i.available = false;
        return Ok(());
    }
    match f.family {
        Family::Control => control::apply(i, w),
        _ => floating::apply(f, i, w),
    }
    Ok(())
}

#[cfg(feature = "encode")]
pub(super) fn word(i: &Instruction<'_>, f: Form) -> Result<u32> {
    if !i.available {
        return Err(Error::Invalid);
    }
    if i.code != f.code || i.operands().len() != f.fields.len() {
        return Err(Error::Operand);
    }
    let mut w = if f.code == PNOP { 0 } else { f.code };
    for (&field, &op) in f.fields.iter().zip(&i.operands) {
        w |= field.pack(op)?;
    }
    if !control::permitted(f.code, w) || !floating::permitted(f, w) {
        return Err(Error::Invalid);
    }
    Ok(w)
}

/// Status masks for an available instruction in this catalog.
pub fn info(i: &Instruction<'_>) -> Option<Info> {
    if i.profile.target != Target::Power || i.profile.options & VLE != 0 || !i.available {
        return None;
    }
    let f = lookup(i.code)?;
    if f.code != i.code || !f.accepts(i.profile) {
        return None;
    }
    f.describe(i)
}

/// Fixed opcode identity including the suffix bits of the mnemonic.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Op(u32);
impl Op {
    /// Validate an extended form ID and return its [`Op`] handle.
    pub fn from_code(code: u32) -> Option<Self> {
        let f = lookup(code)?;
        (code == f.code).then_some(Self(code))
    }
    /// Return the extended [`Op`] matching a decoded instruction, if any.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        if i.profile.target != Target::Power || i.profile.options & VLE != 0 {
            return None;
        }
        Self::from_code(i.code)
    }
    /// Return the numeric form ID matching [`Instruction::code`].
    pub const fn code(self) -> u32 {
        self.0
    }
    fn form(self) -> Form {
        lookup(self.0).expect("extended form")
    }
    /// Return the instruction [`Family`] of this form.
    pub fn family(self) -> Family {
        self.form().family
    }
    /// Return the canonical base mnemonic.
    pub fn mnemonic(self) -> &'static str {
        self.form().name
    }
    /// Return the fixed and operand bitmasks for this form.
    pub fn encoding(self) -> Encoding {
        self.form().encoding()
    }
    /// Look up an extended form by case-insensitive canonical mnemonic.
    pub fn select(name: &str) -> Option<Self> {
        forms().find(|f| f.mnemonic().eq_ignore_ascii_case(name))
    }
    /// A valid example at IP zero on the minimum preset.
    pub fn example(self) -> Result<Instruction<'static>> {
        let f = self.form();
        let mut i = Instruction::new(f.base, 0, &[], 0, "");
        let w = match f.code {
            PNOP => 0,
            control::HASHST | control::HASHCHK => f.code | 1 << 16,
            _ => f.code,
        };
        decode(&mut i, w, f)?;
        i.advance = if f.code == PNOP { 8 } else { 4 };
        Ok(i)
    }
    /// Assemble this extended form with `args` at `ip` under `p`.
    #[cfg(feature = "asm")]
    pub fn assemble(
        self,
        p: Profile,
        ip: u64,
        args: &[Operand<'_>],
    ) -> Result<Instruction<'static>> {
        check(p, ip)?;
        if p.options & VLE != 0 {
            return Err(Error::Profile);
        }
        let f = self.form();
        if !f.accepts(p) {
            return Err(Error::Unsupported);
        }
        if self.0 == PNOP && ip & 63 == 60 {
            return Err(Error::Alignment);
        }
        if args.len() != f.fields.len() {
            return Err(Error::Operand);
        }
        let mut req = Instruction::new(p, ip, &[], self.0, "");
        req.operands[..args.len()].copy_from_slice(args);
        let mut i = Instruction::new(p, ip, &[], 0, "");
        decode(&mut i, word(&req, f)?, f)?;
        i.advance = if self.0 == PNOP { 8 } else { 4 };
        Ok(i)
    }
}

/// All exact decimal FP, VSX binary128 and Book I control selectors.
pub fn forms() -> impl Iterator<Item = Op> {
    control::CODES
        .into_iter()
        .chain(
            [59, 63]
                .into_iter()
                .flat_map(|op| (0..2048).map(move |k| op << 26 | k)),
        )
        .chain([804, 836, 994].into_iter().flat_map(|x| {
            (1..32).flat_map(move |s| [0, 1].map(move |b| 63 << 26 | s << 16 | x << 1 | b))
        }))
        .filter_map(Op::from_code)
}
