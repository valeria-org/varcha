//! FCSR field effects for scalar and paired-single FP instructions.
//! Masks use FCSR bit positions, including transfers through FCCR, FEXR
//! and FENR. See MIPS64 Volume I-A rev 6.01, tables 6.8–6.13.
//!
//! These are static dependencies and potential changes on completion.
//! They do not predict the result, trap delivery or implementation-specific
//! handling of subnormals. [crate::fp_effects] separately reports access to
//! the encoded control register and the logical FCC numbers.

use super::*;

pub const RM: u32 = 3;
pub const FLAGS: u32 = 0x7c;
pub const ENABLES: u32 = 0xf80;
pub const CAUSE: u32 = 0x3f000;
pub const NAN2008: u32 = 1 << 18;
pub const ABS2008: u32 = 1 << 19;
pub const IMPLEMENTATION: u32 = 3 << 21;
pub const FS: u32 = 1 << 24;
pub const FCC: u32 = 0xfe80_0000;

/// Potential IEEE exception classes, in the order of the five Flags bits.
pub const INEXACT: u8 = 1;
pub const UNDERFLOW: u8 = 2;
pub const OVERFLOW: u8 = 4;
pub const DIV_ZERO: u8 = 8;
pub const INVALID: u8 = 16;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum Rounding {
    #[default]
    None = 0,
    /// FCSR.RM selects the rounding direction.
    Current = 1,
    NearestEven = 2,
    TowardZero = 3,
    TowardPositive = 4,
    TowardNegative = 5,
    /// RECIP and RSQRT may depend on FCSR.RM.
    Implementation = 6,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Effects {
    /// FCSR inputs that can be observed. Excludes simple preservation of old bits.
    pub read: u32,
    /// Fields assigned on normal completion, even if the new value is zero.
    pub written: u32,
    /// Additional fields that may change, including sticky flags.
    pub conditional: u32,
    /// Upper bound from the instruction's IEEE exception classes. This
    /// excludes Unimplemented Operation and traps caused by writing control
    /// state. Shift left by 2, 7 or 12 for Flags, Enables or Cause positions.
    pub exceptions: u8,
    pub rounding: Rounding,
}

// FCC0 is below FS. FCC1..7 are above it.
fn fcc_bits(mask: u8) -> u32 {
    u32::from(mask & 1) << 23 | u32::from(mask & 0xfe) << 24
}

fn control(c: FpControl, read: bool, r6: bool) -> Effects {
    let mut e = Effects::default();
    let cc = if r6 { 0 } else { FCC };
    let fields = match c {
        FpControl::Fccr => cc,
        FpControl::Fexr => CAUSE | FLAGS,
        FpControl::Fenr => ENABLES | FS | RM,
        FpControl::Fcsr => cc | FS | CAUSE | ENABLES | FLAGS | RM,
        _ => return e,
    };
    if read {
        e.read = fields;
        if c == FpControl::Fcsr {
            e.read |= IMPLEMENTATION | NAN2008 | ABS2008;
        }
    } else {
        e.written = fields;
        match c {
            // A partial control write can enable an existing cause, or
            // supply a new cause with its enable already set.
            FpControl::Fexr => e.read = ENABLES,
            FpControl::Fenr => e.read = CAUSE,
            FpControl::Fcsr => e.conditional = IMPLEMENTATION,
            _ => {}
        }
    }
    e
}

impl Effects {
    fn arithmetic(&mut self, exceptions: u8, rounding: Rounding, float_input: bool) {
        self.rounding = rounding;
        self.exceptions = exceptions;
        self.written |= CAUSE;
        self.conditional |= u32::from(exceptions) << 2;
        self.read |= u32::from(exceptions) << 7;
        if matches!(rounding, Rounding::Current | Rounding::Implementation) {
            self.read |= RM;
        }
        if float_input {
            self.read |= FS | NAN2008;
        }
    }
}

/// Return FCSR dependencies for a decoded FP instruction. A move, load or
/// store with no FCSR dependency returns a zero record. Non-FP instructions
/// return `None`. Unavailable forms retain the dependencies of their enabled
/// interpretation without implying that they may be executed.
pub fn effects(i: &Instruction<'_>) -> Option<Effects> {
    let fp = fp_effects(i)?;
    let op = if i.profile.options & MICROMIPS != 0 {
        micro::cop1::standard_key(i.profile, i.code)?
    } else {
        i.code
    };
    let r6 = i.profile.options & R6 != 0;
    if let [_, Reg(id)] = i.operands()
        && let Some(c) = fp_control(*id)
    {
        return Some(control(c, fp.control_read != 0, r6));
    }
    let mut e = Effects {
        read: fcc_bits(fp.fcc_read),
        written: fcc_bits(fp.fcc_written),
        ..Default::default()
    };
    let major = op >> 26;
    let format = op >> 21 & 31;
    let function = op & 63;
    const BASIC: u8 = INVALID | OVERFLOW | UNDERFLOW | INEXACT;
    const CONVERT: u8 = INVALID | INEXACT;
    use Rounding::*;
    if major == 19 && function >= 32 {
        // Pre-R6 COP1X multiply-add/subtract, including paired single.
        e.arithmetic(BASIC, Current, true);
    } else if major == 17 && format >= 16 {
        match (format, function) {
            (20 | 21, 0..=31) if r6 => e.arithmetic(INVALID, None, true),
            (_, 48..=63) if !r6 => e.arithmetic(INVALID, None, true),
            (_, 0..=2 | 24 | 25) => e.arithmetic(BASIC, Current, true),
            (_, 3) => e.arithmetic(BASIC | DIV_ZERO, Current, true),
            (_, 4) => e.arithmetic(CONVERT, Current, true),
            (_, 5 | 7) if !r6 => {
                // Older ABS/NEG have an arithmetic interpretation if
                // ABS2008 is clear. R6 treats them as sign-bit operations.
                e.read |= ABS2008 | u32::from(INVALID) << 7;
                e.exceptions = INVALID;
                e.conditional = CAUSE | u32::from(INVALID) << 2;
            }
            (_, 8..=15) => {
                let mode = [NearestEven, TowardZero, TowardPositive, TowardNegative]
                    [(function & 3) as usize];
                e.arithmetic(CONVERT, mode, true);
            }
            (_, 21 | 22) => e.arithmetic(BASIC | DIV_ZERO, Implementation, true),
            (_, 26) => e.arithmetic(BASIC, Current, true),
            (_, 28..=31) => e.arithmetic(INVALID, None, true),
            // Integer sources cannot be NaNs, subnormal or large enough
            // to overflow the destination. CVT.D.W is exact.
            (20, 33) => e.arithmetic(0, None, false),
            (20 | 21, 32 | 33) => e.arithmetic(INEXACT, Current, false),
            (16, 33) => e.arithmetic(INVALID, None, true),
            (17, 32) => e.arithmetic(BASIC, Current, true),
            (_, 36 | 37) => e.arithmetic(CONVERT, Current, true),
            // CLASS, SEL, MOV and PS lane shuffles do not perform arithmetic.
            _ => {}
        }
    }
    Some(e)
}
