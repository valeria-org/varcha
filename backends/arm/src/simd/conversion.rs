//! Fixed-width Advanced SIMD FP conversions, rounding and widening products.
use super::*;
use scalar::{
    FpcrRead, Status,
    control::{from_fixed_flags, input_flags, to_fixed_flags},
    fpsr::{IXC, OFC, UFC},
};

/// Rounding rule for the converted, rounded or accumulated result.
/// The rule is nominal even when all finite inputs convert exactly.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum FpRounding {
    /// Use the current FPCR rounding mode.
    Fpcr = 0,
    /// Round to nearest with ties to even, as FCVTN* and FRINTN.
    NearestEven = 1,
    /// Round to nearest with ties away from zero, as FCVTA* and FRINTA.
    NearestAway = 2,
    /// Round toward plus infinity, as FCVTP* and FRINTP.
    PositiveInfinity = 3,
    /// Round toward minus infinity, as FCVTM* and FRINTM.
    NegativeInfinity = 4,
    /// Round toward zero, as FCVTZ*, FRINTZ, FRINT32Z and FRINT64Z.
    Zero = 5,
    /// Round to odd, as FCVTXN.
    Odd = 6,
    /// Use FPCR unless effective FPCR.AH forces nearest-even and suppresses exceptions.
    BFloat = 7,
}

/// Nominal dependencies for a fixed-width Advanced SIMD FP conversion,
/// round-to-integral instruction or widening multiply-accumulate.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FpConversion {
    /// Includes possible cumulative exceptions and conditional scalar merges.
    pub status: Status,
    /// Unconditional operands, including preserved low lanes on narrowing
    /// high-half forms. See `status.merge_operand` for the separate possibility
    /// of an additional upper-lane read under FPCR control.
    pub registers: Effects,
    /// Rounding rule of the result.
    pub rounding: FpRounding,
    /// Element width of the source Vn, in bits.
    pub source_bits: u8,
    /// Element width of the destination Vd, in bits.
    pub result_bits: u8,
    /// Number of converted or accumulated results.
    pub lanes: u8,
    /// First source lane consumed. In a widening vector product this
    /// selection applies to both inputs unless the last one is indexed.
    pub source_start: u8,
    /// First result lane written. Nonzero when preserving the low half.
    pub result_start: u8,
    /// Selected lane in the last operand of a by-element product.
    pub indexed_lane: Option<u8>,
    /// Operand zero supplies an arithmetic input.
    pub accumulator: bool,
    /// Number of fractional bits in a fixed-point integer operand, else zero.
    pub scale: u8,
    /// Signed range checked by FRINT32* or FRINT64*, in bits, else zero.
    pub integer_limit: u8,
}

enum Kind {
    Widen,
    Narrow(FpRounding),
    Product,
    Integral {
        rounding: FpRounding,
        inexact: bool,
        limit: u8,
    },
    ToInt(FpRounding),
    FromInt,
}

// Only canonical form IDs, with widths and selectors still present. No
// dependence on the printer, register numbers or original input lifetime.
fn classify(code: u32) -> Option<Kind> {
    use FpRounding::*;
    use Kind::*;
    if !matches!(code >> 24 & !1, 0x0e | 0x2e | 0x4e | 0x6e | 0x5e | 0x7e) {
        return None;
    }
    let unsigned = code & (1 << 29) != 0;
    if matches!(code & !0x4080_0000, 0x0e20_ec00 | 0x2e20_cc00)
        || matches!(code & !0x4000_4000, 0x0f80_0000 | 0x2f80_8000)
    {
        return Some(Product);
    }
    if code & !0x4000_0000 == 0x0ea1_6800 {
        return Some(Narrow(BFloat));
    }
    if code & !0x5000_0000 == 0x2e61_6800 {
        return Some(Narrow(Odd));
    }
    match code & !0x4040_0000 {
        0x0e21_7800 => return Some(Widen),
        0x0e21_6800 => return Some(Narrow(Fpcr)),
        _ => {}
    }
    if code & !0x6040_1000 == 0x0e21_e800 {
        return Some(Integral {
            rounding: if unsigned { Fpcr } else { Zero },
            inexact: true,
            limit: if code & 0x1000 == 0 { 32 } else { 64 },
        });
    }
    // Fixed-point IDs retain the width in immh:immb. A zero immh can
    // be a modified immediate, including MOVI or FMOV.
    if matches!(code >> 16 & 255, 16 | 32 | 64) {
        match code & 0x8f80_ffff {
            0x0f00_e400 => return Some(FromInt),
            0x0f00_fc00 => return Some(ToInt(Zero)),
            _ => {}
        }
    }
    // Normalize S/D and the distinct H encoding, retaining bit 23.
    if code & 0x0078_0000 != 0x0078_0000 && code & 0x0038_0000 != 0x0020_0000 {
        return None;
    }
    let key = code & !0x5058_0000;
    match key & !(1 << 29) {
        0x0e21_a800 => return Some(ToInt(NearestEven)),
        0x0e21_b800 => return Some(ToInt(NegativeInfinity)),
        0x0e21_c800 => return Some(ToInt(NearestAway)),
        0x0ea1_a800 => return Some(ToInt(PositiveInfinity)),
        0x0ea1_b800 => return Some(ToInt(Zero)),
        0x0e21_d800 => return Some(FromInt),
        _ => {}
    }
    let rounding = match key {
        0x0e21_8800 => NearestEven,
        0x0e21_9800 => NegativeInfinity,
        0x2e21_8800 => NearestAway,
        0x0ea1_8800 => PositiveInfinity,
        0x0ea1_9800 => Zero,
        0x2ea1_9800 | 0x2e21_9800 => Fpcr,
        _ => return None,
    };
    Some(Integral {
        rounding,
        inexact: key == 0x2e21_9800,
        limit: 0,
    })
}

impl Op {
    /// Check a canonical Advanced SIMD conversion, rounding or widening
    /// multiply-accumulate form ID. Assembly checks profile and operands.
    pub fn fp_conversion(code: u32) -> Option<Self> {
        classify(code)?;
        Self::canonical(code)
    }
}

/// Query a decoded or assembled A64 Advanced SIMD conversion, rounding or
/// widening multiply-accumulate operation. Includes scalar SIMD forms.
/// For scalar FP encodings outside Advanced SIMD use [scalar::status].
/// Returns `None` for unrelated instructions. Unavailable forms expose
/// nominal dependencies only. No cumulative status change is guaranteed.
pub fn fp_conversion(i: &Instruction<'_>) -> Option<FpConversion> {
    use FpRounding::*;
    use Kind::*;
    if i.profile.target != Target::Arm || i.profile.mode != 64 {
        return None;
    }
    let kind = classify(i.code)?;
    let [Reg(d), Reg(n), other, lane, Operand::None] = i.operands else {
        return None;
    };
    let dst = fp_register(d)?.0;
    let src = fp_register(n)?.0;
    let source_bits = src.element_bits() as u8;
    let result_bits = dst.element_bits() as u8;
    let lanes = src.lanes().min(dst.lanes()) as u8;
    let accumulator = matches!(kind, Product);
    // Bit 24 selects either a by-element product or a fractional scale.
    let extra = i.code & (1 << 24) != 0;
    let mut scale = 0;
    let mut indexed_lane = None;
    match (other, lane) {
        (Reg(r), Imm(index))
            if accumulator && extra && index < u64::from(fp_register(r)?.0.lanes()) =>
        {
            indexed_lane = Some(index as u8);
        }
        (Reg(_), Operand::None) if accumulator && !extra => {}
        (Imm(value), Operand::None)
            if extra
                && matches!(kind, FromInt | ToInt(_))
                && (1..=u64::from(source_bits)).contains(&value) =>
        {
            scale = value as u8;
        }
        (Operand::None, Operand::None) if !accumulator && !extra => {}
        _ => return None,
    }
    let high = i.code & (1 << 29) != 0;
    let half = source_bits == 16;
    let mut feature = if half { FP16 } else { 0 };
    let mut integer_limit = 0;
    let (rounding, fpsr_may_set) = match kind {
        Widen => {
            feature = 0;
            (Fpcr, input_flags(half))
        }
        Narrow(mode) => {
            feature = if mode == BFloat { BF16 } else { 0 };
            (mode, input_flags(false) | OFC | UFC | IXC)
        }
        Product => {
            // The addend is S. A tiny result can flush with effective AH and FZ.
            feature = FHM;
            (Fpcr, input_flags(false) | OFC | UFC | IXC)
        }
        Integral {
            rounding,
            inexact,
            limit,
        } => {
            if limit != 0 {
                feature = FRINTTS;
                integer_limit = limit;
            }
            (rounding, input_flags(half) | if inexact { IXC } else { 0 })
        }
        ToInt(mode) => (mode, to_fixed_flags(half, scale)),
        FromInt => (
            Fpcr,
            from_fixed_flags(result_bits, source_bits, !high, scale),
        ),
    };
    Some(FpConversion {
        status: Status {
            options: feature,
            available: i.available && i.profile.options & (NO_FP | NO_ASIMD | feature) == feature,
            fpcr_read: FpcrRead::Always,
            fpsr_may_set,
            merge_operand: (lanes == 1).then_some(0),
        },
        registers: effects(i)?,
        rounding,
        source_bits,
        result_bits,
        lanes,
        source_start: if accumulator && high {
            lanes
        } else {
            src.lanes() as u8 - lanes
        },
        result_start: dst.lanes() as u8 - lanes,
        indexed_lane,
        accumulator,
        scale,
        integer_limit,
    })
}
