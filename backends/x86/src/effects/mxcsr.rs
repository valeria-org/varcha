//! SIMD floating-point control and status (MXCSR) uses. See EFFECTS.md.
use super::*;

/// Invalid operation. MXCSR flag bits 0–5, masks at bits 7–12.
pub const MXCSR_IE: u8 = 1;
/// Denormal operand.
pub const MXCSR_DE: u8 = 2;
/// Divide by zero.
pub const MXCSR_ZE: u8 = 4;
/// Overflow.
pub const MXCSR_OE: u8 = 8;
/// Underflow.
pub const MXCSR_UE: u8 = 16;
/// Precision (inexact result).
pub const MXCSR_PE: u8 = 32;

const ARITH: u8 = MXCSR_IE | MXCSR_DE | MXCSR_OE | MXCSR_UE | MXCSR_PE;

/// MXCSR uses of one SSE, AVX or AVX-512 floating-point form on
/// successful execution, from the Intel SDM's per-instruction "SIMD
/// Floating-Point Exceptions" and MXCSR descriptions. Each possible
/// exception reads its mask bit and sets its sticky flag when masked. An
/// unmasked one raises #XM instead.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Mxcsr {
    /// RC selects the rounding. False for truncation, embedded rounding
    /// and an immediate that overrides it.
    pub rounding: bool,
    /// DAZ applies to floating-point inputs.
    pub daz: bool,
    /// FTZ applies to tiny results: set for an operation that can underflow,
    /// also with suppress-all-exceptions or embedded rounding, which suppress
    /// the flag but not FTZ. VCVTPS2PH can underflow but ignores FTZ.
    pub ftz: bool,
    /// Exception flags the operation can set. Zero with
    /// suppress-all-exceptions or embedded rounding.
    pub exceptions: u8,
    /// A transfer of the whole register: `Read` for STMXCSR and FXSAVE,
    /// `Write` for LDMXCSR and FXRSTOR, conditional for the XSAVE family,
    /// whose state mask selects MXCSR with the SSE or AVX component.
    pub image: Option<Access>,
}

/// Operation classes of the classifier, keyed by the name without its
/// `v` prefix and element suffix.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Class {
    /// Result rounded to the element type: IE, DE, OE, UE, PE and RC.
    Arith,
    Divide,
    Sqrt,
    /// MIN, MAX, RANGE and comparisons: IE and DE, no rounding.
    Compare,
    /// ROUND, RNDSCALE, REDUCE: IE and PE, RC when imm8 bit 2 is set,
    /// no PE when imm8 bit 3 is set.
    Round,
    /// GETEXP and GETMANT: IE and DE.
    Extract,
    /// FIXUPIMM: IE and ZE.
    Fixup,
    /// RCP14, RSQRT14: DAZ only.
    Approximate,
}

fn class(stem: &str) -> Option<Class> {
    use Class::*;
    Some(match stem {
        "add" | "sub" | "mul" | "addsub" | "hadd" | "hsub" | "dp" | "scalef" | "4fmadd"
        | "4fnmadd" | "fmaddc" | "fcmaddc" | "fmulc" | "fcmulc" => Arith,
        "div" => Divide,
        "sqrt" => Sqrt,
        "min" | "max" | "minmax" | "range" | "cmp" | "comi" | "ucomi" | "comx" | "ucomx" => Compare,
        "round" | "rndscale" | "reduce" => Round,
        "getexp" | "getmant" => Extract,
        "fixupimm" => Fixup,
        "rcp14" | "rsqrt14" => Approximate,
        _ if stem.starts_with("fmadd")
            || stem.starts_with("fmsub")
            || stem.starts_with("fnmadd")
            || stem.starts_with("fnmsub") =>
        {
            Arith
        }
        _ => return None,
    })
}

const FLOATS: [&str; 6] = ["ps", "pd", "ss", "sd", "ph", "sh"];
/// Integer element types. `ibs` and `iubs` are the AVX10.2 conversions that
/// saturate to a byte in each element.
const INTEGERS: [&str; 12] = [
    "dq", "qq", "udq", "uqq", "si", "usi", "pi", "w", "uw", "i", "ibs", "iubs",
];

fn float(t: &str) -> bool {
    FLOATS.contains(&t.strip_suffix('x').unwrap_or(t))
}
fn wide(t: &str) -> u8 {
    match t.strip_suffix('x').unwrap_or(t) {
        "pd" | "sd" => 3,
        "ps" | "ss" => 2,
        _ => 1,
    }
}

/// Families whose MXCSR behaviour this query does not classify. The audit
/// reports them as an explicit unknown. See EFFECTS.md.
pub(crate) fn unclassified(name: &str) -> bool {
    let s = name.strip_prefix('v').unwrap_or(name);
    if saturating(s) || byte_saturating(s) || independent(s) {
        return false;
    }
    let Some(rest) = s.strip_prefix("cvt") else {
        return matches!(s, "frczps" | "frczpd" | "frczss" | "frczsd")
            || s.starts_with("exp2")
            || s.starts_with("rcp28")
            || s.starts_with("rsqrt28");
    };
    // AVX10.3 and AVX10_V2_AUX FP8, FP6 and FP4 conversions, and their
    // saturating forms (destinations ending in `s`).
    ["bf8", "hf8", "bf6", "hf6", "bf4", "uf8", "sns", "uns"]
        .iter()
        .any(|t| rest.contains(t))
        || rest
            .split_once('2')
            .is_some_and(|(_, d)| d.len() > 2 && d.ends_with('s') && !float(d))
}

/// Families without MXCSR use on which LLVM 21 (no `mayRaiseFPException`,
/// no MXCSR use) and XED (no MXCSR attribute, exception class E4 or E4NF)
/// agree: the AVX10.2 BF16-to-integer conversions VCVT[T]BF162I[U]BS,
/// VDPPHPS and the AVX10.2 FP8 conversions.
fn independent(s: &str) -> bool {
    matches!(
        s,
        "dpphps" | "cvtbf162ibs" | "cvtbf162iubs" | "cvttbf162ibs" | "cvttbf162iubs"
    ) || fp8_conversion(s)
}

/// AVX10.2 FP8 conversions: VCVTHF82PH, VCVTPH2{BF8,HF8}[S],
/// VCVT2PH2{BF8,HF8}[S] and VCVTBIASPH2{BF8,HF8}[S]. XED 2025.06.08 still
/// listed MXCSR for them. The pinned XED 65b44abb agrees with LLVM 21.
fn fp8_conversion(s: &str) -> bool {
    matches!(
        s,
        "cvthf82ph"
            | "cvtph2bf8"
            | "cvtph2bf8s"
            | "cvtph2hf8"
            | "cvtph2hf8s"
            | "cvt2ph2bf8"
            | "cvt2ph2bf8s"
            | "cvt2ph2hf8"
            | "cvt2ph2hf8s"
            | "cvtbiasph2bf8"
            | "cvtbiasph2bf8s"
            | "cvtbiasph2hf8"
            | "cvtbiasph2hf8s"
    )
}

/// AVX10.2 conversions of single- and half-precision elements to a byte
/// integer with saturation: VCVT[T]{PS,PH}2I[U]BS. XED 65b44abb (MXCSR,
/// class E2) and bddisasm 3.1.2 (IE and PE, class E2) report SIMD
/// floating-point exceptions for them. LLVM 21 gives their base records no
/// MXCSR use and no exception, but gives MXCSR to their embedded-rounding
/// and SAE records, as it does for CVTPS2DQ and CVTTPS2DQ. They take the
/// class of the other floating-point-to-integer conversions.
fn byte_saturating(s: &str) -> bool {
    matches!(
        s,
        "cvtps2ibs"
            | "cvtps2iubs"
            | "cvtph2ibs"
            | "cvtph2iubs"
            | "cvttps2ibs"
            | "cvttps2iubs"
            | "cvttph2ibs"
            | "cvttph2iubs"
    )
}

/// AVX10.2 truncating conversions that saturate instead of returning the
/// integer indefinite: VCVTT{PS,PD}2{DQ,UDQ,QQ,UQQ}S and VCVTT{SS,SD}2[U]SIS.
/// LLVM 21 and XED (2025.06.08 and 65b44abb) report SIMD floating-point
/// exceptions for them. They take the class of the non-saturating truncations.
fn saturating(s: &str) -> bool {
    s.strip_prefix("cvtt")
        .and_then(|r| r.split_once('2'))
        .is_some_and(|(src, dst)| {
            float(src)
                && dst
                    .strip_suffix('s')
                    .is_some_and(|d| matches!(d, "dq" | "udq" | "qq" | "uqq" | "si" | "usi"))
        })
}

// Conversions: `cvt[t][2]SRC2DST`, with the BIAS, NE and RO prefixes.
fn conversion(rest: &str, i: &Instruction<'_>) -> Option<Mxcsr> {
    let (truncating, rest) = match rest.strip_prefix('t') {
        Some(r) if r.contains('2') => (true, r),
        _ => (false, rest),
    };
    let rest = rest.strip_prefix('2').unwrap_or(rest);
    let (src, dst) = rest.split_once('2')?;
    let src = src.strip_prefix('2').unwrap_or(src);
    // A saturating truncation's destination carries an `s` suffix.
    let dst = match dst.strip_suffix('s') {
        Some(d) if truncating && INTEGERS.contains(&d) => d,
        _ => dst,
    };
    let integer = |t: &str| INTEGERS.contains(&t);
    let m = |exceptions: u8, rounding| {
        Some(Mxcsr {
            rounding,
            daz: float(src),
            ftz: exceptions & MXCSR_UE != 0,
            exceptions,
            image: None,
        })
    };
    match (float(src), float(dst)) {
        // Narrowing rounds and can overflow, underflow or lose precision.
        (true, true) if wide(src) > wide(dst) => m(ARITH, true),
        (true, true) => m(MXCSR_IE | MXCSR_DE, false),
        (true, false) if integer(dst) => m(MXCSR_IE | MXCSR_PE, !truncating),
        (false, true) if integer(src) => {
            // A 32-bit integer always fits a double.
            let exact = wide(dst) == 3
                && (matches!(src, "dq" | "udq" | "pi") || source_bits(i) == Some(32));
            // Half precision overflows above 65504, which every integer
            // source except a signed word can exceed (bddisasm: OE and PE).
            let overflow = wide(dst) == 1 && src != "w";
            match (exact, overflow) {
                (true, _) => None,
                (false, true) => m(MXCSR_OE | MXCSR_PE, true),
                (false, false) => m(MXCSR_PE, true),
            }
        }
        _ => None,
    }
}

// Width of the integer source of CVTSI2SD and CVTUSI2SD.
fn source_bits(i: &Instruction<'_>) -> Option<u16> {
    match *i.operands().last()? {
        Operand::Reg(id) => Some(Register::from_id(id).ok()?.bits()),
        Operand::Mem(m) => Some(m.width),
        _ => None,
    }
}

fn immediate(i: &Instruction<'_>) -> Option<u64> {
    i.operands().iter().rev().find_map(|o| match *o {
        Operand::Imm(v) => Some(v),
        _ => None,
    })
}

fn form_name(i: &Instruction<'_>) -> Option<&'static str> {
    forms::form(
        forms::key(i.code),
        ((i.code >> 10) & 15) as u8,
        forms::from_size_tag(((i.code >> 14) & 15) as u8),
        address_bits(i.profile, i.modifiers),
        i.modifiers,
        ((i.code >> 27) & 7) as u8,
    )
    .ok()
    .map(|f| f.name)
}

/// MXCSR uses of a recognized form, or `None` for a form that neither
/// reads nor writes MXCSR. Forms listed as unclassified in EFFECTS.md also
/// return `None`; `audit` reports them as unknown.
pub fn mxcsr(i: &Instruction<'_>) -> Option<Mxcsr> {
    if i.profile.target != Target::X86 {
        return None;
    }
    let op = forms::key(i.code);
    let name = form_name(i)?;
    let image = |a| {
        Some(Mxcsr {
            image: Some(a),
            ..Mxcsr::default()
        })
    };
    match name {
        "ldmxcsr" | "vldmxcsr" | "fxrstor" | "fxrstor64" => return image(Access::Write),
        "stmxcsr" | "vstmxcsr" | "fxsave" | "fxsave64" => return image(Access::Read),
        _ if state_op(i).is_some() => {
            return match name.strip_prefix('x') {
                Some(s) if s.starts_with("save") => image(Access::ConditionalRead),
                Some(s) if s.starts_with("rstor") => image(Access::ConditionalWrite),
                _ => None,
            };
        }
        _ => {}
    }
    if let Some(a) = ace_mxcsr(i) {
        return Some(Mxcsr {
            rounding: a.read & 0x6000 != 0,
            daz: a.read & 0x40 != 0,
            ftz: a.read & 0x8000 != 0,
            exceptions: (a.written & 0x3f) as u8,
            image: None,
        });
    }
    // Vector maps only: the string CMPSD and MOVSD share names.
    if op < 0x200 || unclassified(name) {
        return None;
    }
    let s = name.strip_prefix('v').unwrap_or(name);
    if independent(s) {
        return None;
    }
    let mut m = if let Some(rest) = s.strip_prefix("cvt") {
        conversion(rest, i)?
    } else {
        let (stem, t) = FLOATS
            .iter()
            .find_map(|t| s.strip_suffix(t).map(|stem| (stem, *t)))?;
        let c = class(stem)?;
        let (exceptions, rounding) = match c {
            Class::Arith => (ARITH, true),
            Class::Divide => (ARITH | MXCSR_ZE, true),
            Class::Sqrt => (MXCSR_IE | MXCSR_DE | MXCSR_PE, true),
            Class::Compare | Class::Extract => (MXCSR_IE | MXCSR_DE, false),
            Class::Fixup => (MXCSR_IE | MXCSR_ZE, false),
            Class::Approximate => (0, false),
            Class::Round => {
                let imm = immediate(i).unwrap_or(0);
                let pe = if imm & 8 != 0 { 0 } else { MXCSR_PE };
                // A half-precision RNDSCALE result can be 2^-15, below the
                // smallest normal (bddisasm: IE, UE and PE).
                let ue = if stem == "rndscale" && wide(t) == 1 {
                    MXCSR_UE
                } else {
                    0
                };
                (MXCSR_IE | pe | ue, imm & 4 != 0)
            }
        };
        Mxcsr {
            rounding,
            daz: true,
            ftz: exceptions & MXCSR_UE != 0,
            exceptions,
            image: None,
        }
    };
    if name.ends_with("ps2ph") {
        // VCVTPS2PH takes RC from MXCSR only when imm8 bit 2 is set. It can
        // underflow, but its result does not change with FTZ, measured on a
        // Core Ultra 7 265 (tools/check_mxcsr.rs).
        m.rounding = immediate(i).is_some_and(|v| v & 4 != 0);
        m.ftz = false;
    }
    if s == "cvtph2ps" {
        // The F16C conversion and its EVEX form raise only IE and ignore
        // DAZ, measured on a Core Ultra 7 265 (bddisasm: IE). VCVTPH2PSX
        // keeps the widening class.
        m.exceptions = MXCSR_IE;
        m.daz = false;
    }
    // EVEX embedded rounding implies SAE. Plain SAE keeps the rounding.
    // Both suppress the flags and keep DAZ and FTZ.
    match ((i.modifiers & ROUNDING) >> 21, i.modifiers & EVEX != 0) {
        (1..=4, true) => {
            m.rounding = false;
            m.exceptions = 0;
        }
        (5, true) => m.exceptions = 0,
        _ => {}
    }
    // An integer source with embedded rounding consults nothing.
    (m != Mxcsr::default()).then_some(m)
}
