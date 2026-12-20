//! AArch32 scalar floating point and transfers. A32 and T32 share the
//! coprocessor fields. Form keys use the fixed bits from the encoding
//! with the A32 condition removed, except for unconditional encodings.
//! Use [Precision::reg] to construct register operands. The F16 instructions
//! use S registers too. See [crate::simd::effects] for D-register aliases.
use super::*;
use Precision::*;
mod catalog;
pub use catalog::forms;
mod data;
#[cfg(feature = "encode")]
mod pack;
#[cfg(feature = "format")]
mod print;
pub(crate) mod transfer;
pub use data::Scalar;
#[cfg(feature = "asm")]
pub use pack::{assemble, assemble_thumb};
#[cfg(feature = "format")]
pub(crate) use print::render;
pub use transfer::System;

/// VMRS's APSR destination, distinct from R15.
pub const APSR_NZCV: u16 = 704;
/// Compact status mask for FPSCR.NZCV, separate from the core flags.
pub const FPSCR_NZCV: u32 = NZCV << 9;
/// Data-dependent FPSCR control settings, including rounding and denormals.
pub const FPSCR_CONTROL: u32 = 1 << 13;
/// Cumulative FP exception status. This is a conservative group mask.
pub const FPSCR_EXCEPTIONS: u32 = 1 << 14;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
/// VFP scalar floating-point precision.
pub enum Precision {
    /// IEEE-754 half precision (16-bit).
    F16 = 1,
    /// IEEE-754 single precision (32-bit).
    F32 = 2,
    /// IEEE-754 double precision (64-bit).
    F64 = 3,
}
impl Precision {
    /// Construct the Varcha register ID for index `n`.
    pub fn reg(self, n: u8) -> Result<u16> {
        self.view().reg(n)
    }
    /// Width in bits (16, 32 or 64).
    pub const fn bits(self) -> u16 {
        8 << self as u8
    }
    const fn field(self) -> u32 {
        0x800 | ((self as u32) << 8)
    }
    fn view(self) -> FpView {
        if self == F64 { FpView::D } else { FpView::S }
    }
    fn ty(self) -> u32 {
        match self {
            F16 => 3,
            F32 => 0,
            F64 => 1,
        }
    }
    fn suffix(self) -> &'static str {
        match self {
            F16 => "f16",
            F32 => "f32",
            F64 => "f64",
        }
    }
    fn num(self, w: u32, at: u32, top: u32) -> u32 {
        let lo = w >> at & 15;
        let hi = w >> top & 1;
        if self == F64 {
            hi << 4 | lo
        } else {
            lo << 1 | hi
        }
    }
    fn operand(self, w: u32, at: u32, top: u32) -> Operand<'static> {
        self.view().op(self.num(w, at, top))
    }
}

/// A checked fixed-bit selector shared across execution states. The chosen
/// operand precision and rounding direction are part of the selector.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Op(u32);
impl Op {
    /// Recover a VFP operation. Returns None for unrelated instructions.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        Some(descriptor(i)?.op)
    }
    /// Identify a form from a canonical A32 or T32 key.
    pub fn from_code(code: u32) -> Option<Self> {
        let c = if code >> 28 == 0 {
            code | 0xe000_0000
        } else {
            code
        };
        let op = describe(c)?.op;
        (op.0 == c).then_some(op)
    }
    /// Return the canonical form ID for `p`'s execution state.
    pub const fn code(self, p: Profile) -> u32 {
        if p.mode == 32 && self.0 >> 28 == 14 {
            self.0 & 0x0fff_ffff
        } else {
            self.0
        }
    }
    /// A32 condition or Thumb IT permitted for this encoding.
    pub fn predicable(self) -> bool {
        describe(self.0).is_some_and(|s| s.predicable())
    }
    /// Additional A-profile requirement (FP16, BF16 or JSCVT), or zero
    /// for a base form. The bank-disable switches and M-profile limits
    /// are evaluated separately for the selected operands.
    pub fn options(self) -> u64 {
        describe(self.0).map_or(0, |f| f.feature)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Shape {
    Three,
    Unary,
    Compare,
    Zero,
    Fixed,
    Immediate,
    Core,
    Pair,
    Control,
    Lane(u8),
    Duplicate(u8),
    Single,
    List,
}
use Shape::*;

#[derive(Clone, Copy)]
struct Form {
    op: Op,
    shape: Shape,
    name: &'static str,
    suffix: [&'static str; 2],
    precision: Precision,
    d: Precision,
    m: Precision,
    feature: u64,
    merge: bool,
    fp_math: bool,
}
impl Form {
    fn new(code: u32, p: Precision, shape: Shape, name: &'static str) -> Self {
        Self {
            op: Op(code),
            shape,
            name,
            suffix: ["", ""],
            precision: p,
            d: p,
            m: p,
            feature: if p == F16 { FP16 } else { 0 },
            merge: false,
            fp_math: false,
        }
    }
    fn predicable(self) -> bool {
        self.op.0 >> 28 != 15 && !matches!(self.feature, FP16 | JSCVT)
    }
    fn enabled(self, p: Profile) -> bool {
        if p.options & NO_FP != 0 {
            return false;
        }
        if p.extensions_1 & R_SP_ONLY != 0 {
            // DDI0568A.b D1.3, Table D1-2. Doubleword transfers remain
            // available without double-precision arithmetic.
            return self.feature == 0
                && match self.shape {
                    Duplicate(_) | Lane(8 | 16) => false,
                    Core | Pair | Single | List | Control | Lane(32) => true,
                    _ => self.d != F64 && self.m != F64,
                };
        }
        if p.options & M_PROFILE == 0 {
            if (matches!(self.shape, Duplicate(_) | Lane(8 | 16))) && p.options & NO_ASIMD != 0 {
                return false;
            }
            return p.options & self.feature == self.feature;
        }
        let fp = p.options & (M_FP | M_FP64) != 0;
        let mve = p.options & MVE != 0;
        let pair_or_scalar = matches!(self.shape, Core | Pair | Single | List);
        match self.shape {
            Control => return (fp || mve) && self.op.0 >> 16 & 15 == 1,
            Duplicate(_) => return mve && self.op.0 & 0x200000 != 0,
            Lane(bits) => return mve || fp && bits == 32,
            Unary if mve && self.name == "vmov" => return true,
            _ => {}
        }
        // DDI0553B.v C2.4.63-64 also permits the deprecated padded
        // list transfers for disassembly and reassembly with FP or MVE.
        if pair_or_scalar {
            if mve {
                return true;
            }
            return fp && p.options & self.feature == self.feature;
        }
        fp && p.options & self.feature == self.feature
            && (p.options & M_FP64 != 0 || self.d != F64 && self.m != F64)
    }
    fn bank_available(self, i: &Instruction<'_>) -> bool {
        self.enabled(i.profile)
            && (i.profile.options & M_PROFILE == 0 && i.profile.extensions_1 & R_SP_ONLY == 0
                || (!i
                    .operands()
                    .iter()
                    .any(|o| matches!(o, Reg(304..=319 | 168..=175)))
                    && !matches!(i.operands, [Mem(_),Reg(first @ 288..=303),Imm(n),..] if n>u64::from(304-first))))
    }
}

fn describe(w: u32) -> Option<Form> {
    let p = match w >> 8 & 15 {
        9 => F16,
        10 => F32,
        11 => F64,
        _ => return None,
    };
    match w >> 24 {
        0xee | 0xfe if w & 16 == 0 => data::form(w, p),
        0xec..=0xee => transfer::form(w, p),
        _ => None,
    }
}
fn descriptor(i: &Instruction<'_>) -> Option<Form> {
    if i.profile.target != Target::Arm || !matches!(i.profile.mode, 16 | 32) {
        return None;
    }
    let c = if i.profile.mode == 32 && i.code >> 28 == 0 {
        i.code | 0xe000_0000
    } else {
        i.code
    };
    let f = describe(c)?;
    (f.op.code(i.profile) == i.code).then_some(f)
}
pub(crate) fn decode(i: &mut Instruction<'_>, w: u32) -> Option<Result<()>> {
    if w & 0x0c00_0000 != 0x0c00_0000 {
        return None;
    }
    let arm = i.profile.mode == 32;
    let cond = w >> 28;
    let w = if arm && cond < 15 {
        w & 0x0fff_ffff | 0xe000_0000
    } else {
        w
    };
    let form = describe(w)?;
    if arm && cond < 14 {
        pred(i, cond);
    }
    Some(unpack(i, w, form))
}

fn unpack(i: &mut Instruction<'_>, w: u32, f: Form) -> Result<()> {
    if condition(i).is_some() && !f.predicable() {
        return Err(Error::Context);
    }
    let op = f.op.code(i.profile);
    if w >> 24 == 0xfe || w >> 24 == 0xee && w & 16 == 0 {
        data::unpack(i, w, op, f)?;
    } else {
        transfer::unpack(i, w, op, f)?;
    }
    i.available = f.bank_available(i);
    Ok(())
}

pub(crate) fn immediate(i: &Instruction<'_>) -> Option<f64> {
    let f = descriptor(i)?;
    if f.shape != Immediate {
        return None;
    }
    let Imm(value) = i.operands[1] else {
        return None;
    };
    let n = a64::float::compress(value, f.precision.ty()).ok()?;
    Some(f64::from_bits(a64::float::expand(n, 1)))
}

#[cfg(feature = "encode")]
pub(crate) fn encode(i: &Instruction<'_>, ip: u64) -> Option<Result<u32>> {
    if i.code & 0x0c00_0000 != 0x0c00_0000 {
        return None;
    }
    let f = descriptor(i)?;
    Some(pack::word(i, ip, f))
}

/// D-register aliases of all operands, including S pairs, lanes, Q
/// registers and lists. A partial write retains the old sibling half.
/// Core masks include the base register and a possible writeback.
pub fn effects(i: &Instruction<'_>) -> Option<simd::Effects> {
    let f = descriptor(i)?;
    let mut effects = simd::Effects::default();
    let mut reads = 0u64;
    let mut writes = 0u64;
    for (slot, op) in i.operands().iter().enumerate() {
        let r = i.effects.reads & 1 << slot != 0;
        let w = i.effects.writes & 1 << slot != 0;
        match *op {
            Reg(n @ 0..=15) => {
                if r {
                    effects.gpr_read |= 1 << n;
                }
                if w {
                    effects.gpr_written |= 1 << n;
                }
            }
            Reg(n @ (160..=175 | 256..=319)) => {
                let (first, size) = match n {
                    160..=175 => ((n - 160) * 4, 4),
                    256..=287 => (n - 256, 1),
                    _ => ((n - 288) * 2, 2),
                };
                let count = if f.shape == List {
                    let Imm(c @ 1..=32) = i.operands[2] else {
                        return None;
                    };
                    c as u16
                } else {
                    1
                };
                let bits = size * count;
                if first + bits > 64 {
                    return None;
                }
                let mask = (u64::MAX >> (64 - bits)) << first;
                if r {
                    reads |= mask;
                }
                if w {
                    writes |= mask;
                }
            }
            Mem(m) if m.base < 16 => {
                effects.gpr_read |= 1 << m.base;
                if i.modifiers & WRITEBACK != 0 {
                    effects.gpr_written |= 1 << m.base;
                }
            }
            Mem(_) => return None,
            _ => {}
        }
    }
    let mut active = reads | writes;
    while active != 0 {
        let d = active.trailing_zeros() / 2;
        let mask = 3u64 << (d * 2);
        if writes & mask != 0 {
            effects.vector_written |= 1 << d;
        }
        if reads & mask != 0 || writes & mask != mask {
            effects.vector_read |= 1 << d;
        }
        active &= !mask;
    }
    Some(effects)
}

pub(crate) fn fixed_pc(i: &Instruction<'_>) -> bool {
    matches!(i.operands[0], Mem(Memory { base: 15, .. }))
        && descriptor(i).is_some_and(|f| f.shape == List)
}

/// Signed byte adjustment of a VFP list's base, including any legacy X
/// padding. Returns zero for a list without writeback and None for nonlists.
pub fn writeback(i: &Instruction<'_>) -> Option<i16> {
    let f = descriptor(i)?;
    if f.shape != List {
        return None;
    }
    if i.modifiers & WRITEBACK == 0 {
        return Some(0);
    }
    let Mem(m) = i.operands[0] else {
        return None;
    };
    let size = (m.width / 8) as i16 + if f.op.0 & 1 != 0 { 4 } else { 0 };
    Some(if f.op.0 & 0x01000000 != 0 {
        -size
    } else {
        size
    })
}
