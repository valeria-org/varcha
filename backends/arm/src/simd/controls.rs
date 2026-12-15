//! Control dependencies shared by scalar FP and fixed-width SIMD FP.
use super::*;
use scalar::{
    FpcrRead, Status,
    control::input_flags,
    fpsr::{IOC, IXC, OFC, UFC},
};

/// Field masks in the A64 floating-point mode register.
/// Some forms use only the low bits of a scaling field.
pub mod fpmr {
    /// F8S1, bits 2:0: FP8 format of the first source, also used by
    /// F1CVTL and BF1CVTL.
    pub const F8S1: u64 = 7;
    /// F8S2, bits 5:3: FP8 format of the second source, also used by
    /// F2CVTL and BF2CVTL.
    pub const F8S2: u64 = 7 << 3;
    /// F8D, bits 8:6: FP8 format of the destination of a narrowing
    /// conversion.
    pub const F8D: u64 = 7 << 6;
    /// OSM, bit 14: saturate overflowing results of FP8 multiplications.
    pub const OSM: u64 = 1 << 14;
    /// OSC, bit 15: saturate overflowing results of conversions to FP8.
    pub const OSC: u64 = 1 << 15;
    /// LSCALE, bits 22:16: left-shift scaling of F1CVTL, BF1CVTL and FP8
    /// products.
    pub const LSCALE: u64 = 127 << 16;
    /// NSCALE, bits 31:24: signed scaling of conversions to FP8.
    pub const NSCALE: u64 = 255 << 24;
    /// LSCALE2, bits 37:32: left-shift scaling of F2CVTL and BF2CVTL.
    pub const LSCALE2: u64 = 63 << 32;
}

/// Implicit controls of an A64 floating-point operation. Unavailable
/// instructions describe nominal dependencies only.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FpControls {
    /// Required extra bits in `Profile.options`.
    pub options: u64,
    /// Required extra bits in `Profile.extensions`.
    pub extensions: u64,
    /// Whether the decoding profile provides the form, including the bits
    /// above.
    pub available: bool,
    /// Use of FPCR by the operation.
    pub fpcr_read: FpcrRead,
    /// Mask of consulted [fpmr] fields or subfields. A field may be
    /// consulted even when changing it cannot affect a particular result.
    pub fpmr_read: u64,
    /// Possible cumulative exception updates in their FPSR positions.
    /// `Some(0)` excludes exceptions. `None` leaves the mask unresolved.
    /// Existing ones are preserved. No status update is guaranteed.
    pub fpsr_may_set: Option<u8>,
    /// Operand supplying upper V bits only if Arm's IsMerging holds.
    pub merge_operand: Option<u8>,
}

impl From<Status> for FpControls {
    fn from(s: Status) -> Self {
        Self {
            options: s.options,
            extensions: 0,
            available: s.available,
            fpcr_read: s.fpcr_read,
            fpmr_read: 0,
            fpsr_may_set: Some(s.fpsr_may_set),
            merge_operand: s.merge_operand,
        }
    }
}

/// Query scalar FP or fixed-width Advanced SIMD FP controls, including mixed
/// precision and the LUTI forms of [mixed]. Unresolved predicates include
/// both paths. Returns `None` for unrelated instructions. For fixed-width
/// integer saturation use [saturation].
pub fn fp_controls(i: &Instruction<'_>) -> Option<FpControls> {
    inspect(i, None)
}

/// As [fp_controls], resolving scalar conditional comparisons with
/// PSTATE.NZCV. N occupies bit 3 and V bit 0. Higher bits are invalid.
pub fn fp_controls_with_nzcv(i: &Instruction<'_>, nzcv: u8) -> Option<FpControls> {
    if nzcv > 15 {
        return None;
    }
    inspect(i, Some(nzcv))
}

fn inspect(i: &Instruction<'_>, nzcv: Option<u8>) -> Option<FpControls> {
    use mixed::Operation::*;
    if i.profile.target != Target::Arm || i.profile.mode != 64 {
        return None;
    }
    if matches!(i.code >> 24, 0x1e | 0x1f | 0x9e) {
        return match nzcv {
            Some(n) => scalar::status_with_nzcv(i, n),
            None => scalar::status(i),
        }
        .map(Into::into);
    }
    let (feature, extension, fpcr_read, fpmr_read, fpsr_may_set) =
        match (i.code, mixed::Form::from_code(i.code)) {
            // Vector FMOV copies the expanded immediate without conversion.
            (0x0f00_f400 | 0x4f00_f400 | 0x6f00_f400 | 0x0f00_fc00 | 0x4f00_fc00, _) => {
                let feature = if i.code & 0x800 != 0 { FP16 } else { 0 };
                (feature, 0, FpcrRead::Never, 0, Some(0))
            }
            (_, Some(form)) => {
                let arithmetic = input_flags(form.views().0.element_bits() == 16) | OFC | UFC | IXC;
                let flags = match form.operation() {
                    Luti2 | Luti4 => 0,
                    // FPAbsMax and FPAbsMin disable input flushing.
                    Famax | Famin => IOC,
                    Fscale => arithmetic,
                    // Narrowing disables input and output flushing. FP8
                    // widening to H can underflow after downscaling. Even
                    // the largest permitted downscale fits exactly in BF16.
                    Fcvtn | Fcvtn2 => IOC | OFC | UFC | IXC,
                    F1cvtl | F1cvtl2 | F2cvtl | F2cvtl2 => IOC | UFC | IXC,
                    Bf1cvtl | Bf1cvtl2 | Bf2cvtl | Bf2cvtl2 => IOC,
                    // FP16 FDOT and widening FMMLA add to an S accumulator,
                    // so even IDC and output flush are possible. Non-widening
                    // FMMLA uses H arithmetic throughout. FP8 suppresses exceptions.
                    Fdot | Fmmla if form.views().1.element_bits() == 16 => arithmetic,
                    Fdot | Fmmla | Fmlalb | Fmlalt | Fmlallbb | Fmlallbt | Fmlalltb | Fmlalltt => 0,
                    _ => return None,
                };
                let fpcr = if form.uses_fpcr() {
                    FpcrRead::Always
                } else {
                    FpcrRead::Never
                };
                (
                    form.options(),
                    form.extensions(),
                    fpcr,
                    form.fpmr_read(),
                    Some(flags),
                )
            }
            _ => {
                let s = fp_arithmetic(i)
                    .map(|f| f.status)
                    .or_else(|| fp_conversion(i).map(|f| f.status))
                    .or_else(|| fp_bf16(i).map(|f| f.status))
                    .or_else(|| fp_complex(i).map(|f| f.status))?;
                return Some(s.into());
            }
        };
    Some(FpControls {
        options: feature,
        extensions: extension,
        available: i.available
            && i.profile.options & (NO_FP | NO_ASIMD | feature) == feature
            && i.profile.extensions & extension == extension,
        fpcr_read,
        fpmr_read,
        fpsr_may_set,
        merge_operand: None,
    })
}
