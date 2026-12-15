//! Control dependencies and cumulative status for scalar FP.
//! See SCALAR-FP.md for the Arm pseudocode and bounds of this analysis.

use super::*;

/// A64 FPSR cumulative exception bits, in their architectural positions.
/// These flags are distinct from PSTATE.NZCV and FPSR.QC.
pub mod fpsr {
    /// Invalid Operation.
    pub const IOC: u8 = 1 << 0;
    /// Divide by Zero.
    pub const DZC: u8 = 1 << 1;
    /// Overflow.
    pub const OFC: u8 = 1 << 2;
    /// Underflow.
    pub const UFC: u8 = 1 << 3;
    /// Inexact.
    pub const IXC: u8 = 1 << 4;
    /// Input Denormal.
    pub const IDC: u8 = 1 << 7;
}

use fpsr::*;

/// Use of [crate::system::FPCR] in the instruction operation, assuming
/// execution is permitted. Some controls depend on optional CPU features.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum FpcrRead {
    /// The operation does not read FPCR, as for FMOV, FCSEL or a failed
    /// FCCMP condition.
    Never = 0,
    /// Only the passing path of an unresolved conditional compare uses FPCR.
    Conditional = 1,
    /// The operation reads FPCR.
    Always = 2,
}

/// Nominal implicit state for A64 scalar FP and Advanced SIMD floating-point forms.
/// The form remains inspectable on a profile where it is disabled.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Status {
    /// Additional Profile.options bits beyond the form's base FP or SIMD support.
    pub options: u64,
    /// Whether this form is available in the selected decode profile.
    pub available: bool,
    /// Use of FPCR by the operation.
    pub fpcr_read: FpcrRead,
    /// Conservative union of [fpsr] bits that the instruction could set.
    /// Existing ones are preserved. No status update is guaranteed.
    pub fpsr_may_set: u8,
    /// Zero-based operand supplying upper V bits if Arm's IsMerging holds.
    /// None means no FPCR-controlled upper-lane merge.
    pub merge_operand: Option<u8>,
}

/// Include both paths of an unresolved FCCMP or FCCMPE.
pub fn status(i: &Instruction<'_>) -> Option<Status> {
    inspect(i, None)
}

/// Resolve the conditional path using PSTATE.NZCV (N=8, Z=4, C=2, V=1).
pub fn status_with_nzcv(i: &Instruction<'_>, nzcv: u8) -> Option<Status> {
    if nzcv > 15 {
        return None;
    }
    inspect(i, Some(nzcv))
}

// FPUnpackBase flushes half subnormals without an Input Denormal
// exception. FPProcessDenorm* also excludes 16-bit inputs.
pub(in crate::simd) fn input_flags(half: bool) -> u8 {
    IOC | if half { 0 } else { IDC }
}

pub(in crate::simd) fn to_fixed_flags(half: bool, scale: u8) -> u8 {
    // Multiplying binary16 by 2^24 removes every fractional bit.
    // Out-of-range values use IOC.
    input_flags(half) | if half && scale >= 24 { 0 } else { IXC }
}

pub(in crate::simd) fn from_fixed_flags(dst: u8, bits: u8, signed: bool, scale: u8) -> u8 {
    // Scaling changes the exponent only. All 32-bit integers fit exactly
    // in a D significand. Binary16 can overflow or flush a tiny result.
    match dst {
        64 if bits <= 32 => 0,
        16 => {
            let mut flags = IXC;
            if bits >= 16 + u8::from(signed) + scale {
                flags |= OFC;
            }
            if scale > 14 {
                flags |= UFC;
            }
            flags
        }
        _ => IXC,
    }
}

fn inspect(i: &Instruction<'_>, nzcv: Option<u8>) -> Option<Status> {
    let a = analyze(i, nzcv)?;
    let code = i.code;
    let mixed = mixed::scalar(code).is_some();
    let feature = if mixed { FPRCVT } else { float::feature(code) };
    let mut out = Status {
        options: feature,
        available: i.available && i.profile.options & (NO_FP | feature) == feature,
        fpcr_read: FpcrRead::Always,
        fpsr_may_set: 0,
        merge_operand: None,
    };
    let ty = code >> 22 & 3;
    let input = input_flags(ty == 3);
    let arithmetic = input | OFC | UFC | IXC;
    let key = code & 0x7f3f_ffff;
    let (flags, merge) = match key {
        // FMOV, including the upper-lane transfers, and FCSEL copy bits.
        0x1e20_1000 | 0x1e20_4000 | 0x1e26_0000 | 0x1e27_0000 | 0x1e2e_0000 | 0x1e2f_0000
        | 0x1e20_0c00 => {
            out.fpcr_read = FpcrRead::Never;
            (0, None)
        }
        // FCMP/E (register and zero) and FCCMP/E. A failed predicate
        // selects the fallback NZCV without calling FPCompare.
        0x1e20_2000 | 0x1e20_2008 | 0x1e20_2010 | 0x1e20_2018 => (input, None),
        0x1e20_0400 | 0x1e20_0410 => {
            match a.condition_passed {
                None => out.fpcr_read = FpcrRead::Conditional,
                Some(false) => out.fpcr_read = FpcrRead::Never,
                Some(true) => {}
            }
            (
                if a.condition_passed == Some(false) {
                    0
                } else {
                    input
                },
                None,
            )
        }
        // FABS and FNEG can use FPCR.AH and NEP but suppress exceptions.
        0x1e20_c000 | 0x1e21_4000 => (0, Some(0)),
        0x1e21_c000 => (input | IXC, Some(0)), // FSQRT
        0x1e3e_0000 => (input | IXC, None),    // FJCVTZS
        0x1e23_4000 => (arithmetic, Some(0)),  // BFCVT
        // FCVT. Widening is exact for every finite source value.
        0x1e22_4000 | 0x1e22_c000 | 0x1e23_c000 => {
            let widening = ty == 3 || key == 0x1e22_c000;
            (if widening { input } else { arithmetic }, Some(0))
        }
        // FRINTX and FEAT_FRINTTS use exact rounding. Other FRINT
        // forms, including FRINTI, suppress the Inexact exception.
        _ if key & 0x7f20_7fff == 0x1e20_4000 => {
            let flags = match code >> 15 & 63 {
                8..=12 | 15 => input,
                14 | 16..=19 => input | IXC,
                _ => return None,
            };
            (flags, Some(0))
        }
        _ if key >> 24 == 0x1f => (arithmetic, Some(3)), // fused, merge from Va
        _ if key & 0xfff == 0x800 => {
            let flags = match key >> 12 & 15 {
                0 | 2 | 3 | 8 => arithmetic,
                1 => arithmetic | DZC, // FDIV
                4 | 5 => input,        // FMAX / FMIN
                // FPMaxNum / FPMinNum call the ordinary selection rule
                // even under AH. Allow flushing a selected S/D subnormal.
                6 | 7 if ty != 3 => input | UFC | IXC,
                6 | 7 => input,
                _ => return None,
            };
            (flags, Some(1))
        }
        _ if key & 0xffff == 0 => {
            let op = key >> 16 & 31;
            let fixed = key & (1 << 21) == 0;
            let scale = if fixed {
                let Imm(n @ 1..=64) = i.operands[2] else {
                    return None;
                };
                n as u8
            } else {
                0
            };
            if matches!(op, 2 | 3 | 28 | 29) {
                let dst = match ty {
                    0 => 32,
                    1 => 64,
                    3 => 16,
                    _ => return None,
                };
                let bits = if code >> 31 != 0 { 64 } else { 32 };
                (from_fixed_flags(dst, bits, op & 1 == 0, scale), Some(0))
            } else {
                (to_fixed_flags(ty == 3, scale), mixed.then_some(0))
            }
        }
        _ => return None,
    };
    out.fpsr_may_set = flags;
    out.merge_operand = merge;
    Some(out)
}
