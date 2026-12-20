//! FPCR, FPMR and FPSR use of SVE and SME floating-point forms.
//!
//! Each element follows the same Arm operation as the scalar or Advanced
//! SIMD instruction of that name, so the masks mirror [simd::fp_controls].
//! Lanes and predication change which elements run, not which exceptions
//! are possible. BF16 arithmetic without widening uses the FP32 exponent
//! range, so FPCR.FZ flushes its inputs with an Input Denormal exception.
//! SME instructions that write ZA generate no floating-point exception and
//! leave the FPSR cumulative flags unchanged. BFSCALE and non-widening
//! BFMMLA use the FP32 exponent range (`rounded(32)`), and BF16 to FP8
//! narrowing (`BFCVT`, `BFCVTN`) delegates to `FPConvertFP8{8, 32}` (disabling
//! denormal flushing and reading the full 8-bit `FPMR.NSCALE`).
use super::*;
use crate::simd::{
    FpControls, fpmr,
    scalar::{
        FpcrRead,
        fpsr::{DZC, IDC, IOC, IXC, OFC, UFC},
    },
};

const fn input(bits: u16) -> u8 {
    // Half-precision inputs flush without an Input Denormal exception.
    IOC | if bits == 16 { 0 } else { IDC }
}

const fn rounded(bits: u16) -> u8 {
    input(bits) | OFC | UFC | IXC
}

/// FP8 operands use these FPMR fields. Products scale by LSCALE, whose
/// usable width depends on the destination precision.
const fn fp8_product(dst: u16) -> u64 {
    let scale = if dst == 16 { 15u64 << 16 } else { fpmr::LSCALE };
    scale | fpmr::OSM | fpmr::F8S2 | fpmr::F8S1
}

const fn fp8_narrow(src: u16) -> u64 {
    let scale = if src == 16 { 31u64 << 24 } else { fpmr::NSCALE };
    scale | fpmr::OSC | fpmr::OSM | fpmr::F8D
}

/// Integer to floating-point conversion. All 32-bit integers fit a double
/// exactly. Half precision overflows for unsigned 16-bit and wider inputs.
const fn from_integer(dst: u16, src: u16, signed: bool) -> u8 {
    match dst {
        64 if src <= 32 => 0,
        16 if src >= 16 + signed as u16 => OFC | IXC,
        _ => IXC,
    }
}

/// FPCR use, possible FPSR exceptions and FPMR fields for an operation with
/// destination and source element widths in bits.
pub(crate) fn classify(name: &str, dst: u16, src: u16) -> Option<(FpcrRead, u8, u64)> {
    use FpcrRead::{Always, Never};
    let fp8 = src == 8 || dst == 8;
    let e = dst;
    let flags = match name {
        "fdup" | "fcpy" | "fexpa" => return Some((Never, 0, 0)),
        // FPAbs, FPNeg and the FTSSEL sign change consult FPCR.AH only.
        "fabs" | "fneg" | "ftssel" => 0,
        // FPAbsMax and FPAbsMin do not flush inputs.
        "famax" | "famin" => IOC,
        "fadd" | "fsub" | "fsubr" | "fmul" | "fmulx" | "fabd" | "fscale" | "ftsmul" | "ftmad"
        | "fmla" | "fmls" | "fnmla" | "fnmls" | "fmad" | "fmsb" | "fnmad" | "fnmsb" | "fcadd"
        | "fcmla" | "faddp" | "faddv" | "faddqv" | "fadda" | "fmopa" | "fmops" | "fmop4a"
        | "fmop4s" | "ftmopa" | "fvdot" | "fvdotb" | "fvdott" | "fdot" | "fmmla" | "fmlal"
        | "fmlsl" | "fmlalb" | "fmlalt" | "fmlslb" | "fmlslt" | "fmlall" | "fmlallbb"
        | "fmlallbt" | "fmlalltb" | "fmlalltt" => {
            if fp8 {
                // FP8 products report no floating-point exceptions.
                return Some((Always, 0, fp8_product(dst)));
            }
            // A widening product accumulates at the destination precision.
            rounded(e.max(src))
        }
        "fdiv" | "fdivr" | "frecpe" => rounded(e) | DZC,
        "fsqrt" | "frintx" | "frint32x" | "frint64x" | "frint32z" | "frint64z" => input(e) | IXC,
        "frinti" | "frintn" | "frintm" | "frintp" | "frinta" | "frintz" => input(e),
        "fmax" | "fmin" | "fmaxv" | "fminv" | "fmaxp" | "fminp" | "fmaxqv" | "fminqv"
        | "frecpx" | "fcmeq" | "fcmge" | "fcmgt" | "fcmle" | "fcmlt" | "fcmne" | "fcmuo"
        | "facge" | "facgt" => input(e),
        // FPMaxNum and FPMinNum can flush a selected S or D subnormal.
        "fmaxnm" | "fminnm" | "fmaxnmv" | "fminnmv" | "fmaxnmp" | "fminnmp" | "fmaxnmqv"
        | "fminnmqv" | "fclamp" => input(e) | if e == 16 { 0 } else { UFC | IXC },
        "frecps" | "frsqrts" if e == 16 => rounded(e),
        "frecps" | "frsqrts" => input(e) | OFC | IXC,
        "frsqrte" => input(e) | DZC,
        "fcvtzs" | "fcvtzu" | "fcvtzsn" | "fcvtzun" => input(src) | IXC,
        "scvtf" | "scvtflt" => from_integer(dst, src, true),
        "ucvtf" | "ucvtflt" => from_integer(dst, src, false),
        // FP8 narrowing disables input and output flushing.
        "fcvt" | "fcvtn" | "fcvtnb" | "fcvtnt" if dst == 8 && matches!(src, 16 | 32) => {
            return Some((Always, IOC | OFC | UFC | IXC, fp8_narrow(src)));
        }
        "fcvt" | "fcvtn" | "fcvtnt" | "fcvtnb" | "fcvtx" | "fcvtxnt" | "fcvtlt" | "fcvtl"
            if !fp8 =>
        {
            // Widening is exact for every finite source value.
            if dst < src { rounded(src) } else { input(src) }
        }
        "f1cvt" | "f1cvtlt" | "f1cvtl" | "f2cvt" | "f2cvtlt" | "f2cvtl" | "bf1cvt" | "bf1cvtlt"
        | "bf1cvtl" | "bf2cvt" | "bf2cvtlt" | "bf2cvtl" => {
            let first = name.contains('1');
            let half = !name.starts_with("bf");
            let bits: u64 = if half { 15 } else { 63 };
            let field = match (first, half) {
                (true, _) => fpmr::F8S1 | bits << 16,
                (false, _) => fpmr::F8S2 | bits << 32,
            };
            let flags = if half { IOC | UFC | IXC } else { IOC };
            return Some((Always, flags, field));
        }
        // BFConvertFP8 calls FPConvertFP8{8, 32}(op :: Zeros{16}, fpcr, fpmr),
        // which disables input/output flushing and reads full 8-bit FPMR.NSCALE.
        "bfcvt" | "bfcvtn" if dst == 8 && src == 16 => {
            return Some((Always, IOC | OFC | UFC | IXC, fp8_narrow(32)));
        }
        // BF16 narrowing rounds like an FP32 operation.
        "bfcvt" | "bfcvtnt" | "bfcvtn" if dst == 16 && src == 32 => rounded(32),
        // BF16 elements have the FP32 exponent range, so FPCR.FZ flushes
        // their subnormal inputs with IDC. BFScale and non-widening
        // BFMatMulAdd also run with fpexc = TRUE in FP32 range. The outer
        // products target ZA.
        "bfadd" | "bfsub" | "bfmul" | "bfmla" | "bfmls" | "bfscale" | "bfmmla"
            if dst == 16 && src == 16 =>
        {
            rounded(32)
        }
        "bfmopa" | "bfmops" | "bfmop4a" | "bfmop4s" | "bftmopa" if src == 16 => rounded(32),
        "bfmax" | "bfmin" if dst == 16 => input(32),
        "bfmaxnm" | "bfminnm" | "bfclamp" if dst == 16 => input(32) | UFC | IXC,
        // FPLogB raises Invalid Operation for a NaN, infinity or zero.
        "flogb" => input(e),
        // Widening BF16 dot products consult FPCR.EBF and report no exception.
        "bfdot" | "bfvdot" | "bfmmla" if dst == 32 => 0,
        "bfmlal" | "bfmlalb" | "bfmlalt" | "bfmlsl" | "bfmlslb" | "bfmlslt" if dst == 32 => {
            rounded(32)
        }
        _ => return None,
    };
    if !matches!(e.max(src), 16 | 32 | 64) {
        return None;
    }
    Some((Always, flags, 0))
}

fn floating(name: &str) -> bool {
    name != "firstp"
        && (name.starts_with('f')
            || name.starts_with("bf")
            || matches!(name, "scvtf" | "ucvtf" | "scvtflt" | "ucvtflt"))
}

/// Destination and widest source element of a scalable operation.
fn widths(bits: &[u16]) -> Option<(u16, u16)> {
    let mut nonzero = bits.iter().copied().filter(|&b| b != 0);
    let dst = nonzero.next()?;
    Some((dst, nonzero.next_back().unwrap_or(dst)))
}

/// FP controls of an SVE floating-point form. None for other instructions.
/// `merge_operand` is always None. SVE predication does not use FPCR.NEP.
pub fn fp_controls(i: &Instruction<'_>) -> Option<FpControls> {
    if !floating(i.mnemonic) {
        return None;
    }
    let info = info(i)?;
    let (dst, src) = widths(&info.element_bits)?;
    let (fpcr_read, flags, fpmr_read) = classify(i.mnemonic, dst, src)?;
    Some(FpControls {
        options: info.options,
        extensions: info.extensions,
        available: i.available,
        fpcr_read,
        fpmr_read,
        fpsr_may_set: Some(flags),
        merge_operand: None,
    })
}

/// FP controls of an SME floating-point form. A ZA destination uses the
/// accumulator element width and reports no FPSR exception.
pub(crate) fn sme_controls(i: &Instruction<'_>, info: &sme::Info) -> Option<FpControls> {
    if !floating(i.mnemonic) {
        return None;
    }
    let (first, src) = widths(&info.element_bits)?;
    let dst = if info.za_bits != 0 {
        info.za_bits
    } else {
        first
    };
    let (fpcr_read, flags, fpmr_read) = classify(i.mnemonic, dst, src)?;
    // Arm's ZA-targeting operations process no floating-point exception
    // and use the default NaN.
    let flags = if info.za_written != 0 { 0 } else { flags };
    Some(FpControls {
        options: info.options,
        extensions: info.extensions,
        available: i.available,
        fpcr_read,
        fpmr_read,
        fpsr_may_set: Some(flags),
        merge_operand: None,
    })
}
