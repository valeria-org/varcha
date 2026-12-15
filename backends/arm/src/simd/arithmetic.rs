//! Fixed-width Advanced SIMD floating-point arithmetic and comparisons.
use super::*;
use scalar::{
    FpcrRead, Status,
    control::input_flags,
    fpsr::{DZC, IXC, OFC, UFC},
};

/// Lane relationships for one fixed-width floating-point operation.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum FpLayout {
    /// One result per first-source lane. An indexed second source broadcasts.
    Elementwise = 0,
    /// Reduce adjacent pairs, first from Vn and then from Vm if present.
    Pairwise = 1,
    /// Reduce all lanes of Vn to a single scalar.
    Across = 2,
}

/// Nominal dependencies for fixed-width SIMD FP arithmetic.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FpArithmetic {
    /// Includes possible cumulative exceptions and conditional scalar merges.
    pub status: Status,
    /// Unconditional operands. See `status.merge_operand` for the separate
    /// possibility of upper-lane reads under FPCR control.
    pub registers: Effects,
    /// How result lanes relate to source lanes.
    pub layout: FpLayout,
    /// Element width of the sources and the result, 16, 32 or 64 bits.
    pub element_bits: u8,
    /// Lane count of the first source, also used by a non-indexed second source.
    pub source_lanes: u8,
    /// Number of result lanes: one for a scalar form or an across-vector
    /// reduction.
    pub result_lanes: u8,
    /// Selected lane of the second source for by-element arithmetic.
    pub indexed_lane: Option<u8>,
    /// Operand zero supplies an arithmetic input to FMLA or FMLS.
    pub accumulator: bool,
    /// Comparison against an immediate zero instead of a register.
    pub compare_zero: bool,
}

enum Kind {
    Sign,
    Root,
    Reciprocal,
    RootEstimate,
    Exponent,
    Correction,
    Binary,
    Divide,
    Product,
    Compare,
    Zero,
    Pair,
    MinMax(FpLayout, bool),
}

// Only canonical fixed-width form IDs. Distinguish the H and S/D encoding
// groups, scalar pairwise vs across, and the by-element opcode map.
fn classify(code: u32) -> Option<Kind> {
    use FpLayout::*;
    use Kind::*;
    if !matches!(code >> 24 & !1, 0x0e | 0x2e | 0x4e | 0x6e | 0x5e | 0x7e) {
        return None;
    }
    let mut key = code & !0x5000_0000;
    if key & (1 << 24) != 0 {
        return match key {
            0x0f00_1000 | 0x0f80_1000 | 0x0fc0_1000 | 0x0f00_5000 | 0x0f80_5000 | 0x0fc0_5000 => {
                Some(Product)
            }
            0x0f00_9000 | 0x0f80_9000 | 0x0fc0_9000 | 0x2f00_9000 | 0x2f80_9000 | 0x2fc0_9000 => {
                Some(Binary)
            }
            _ => None,
        };
    }
    // Normalize D to S in the three-register, unary and reduction groups.
    if matches!(key & 0x0078_0000, 0x0060_0000 | 0x0070_0000) {
        key &= !(1 << 22);
    }
    let reduction = if code & (1 << 28) == 0 {
        Across
    } else {
        Pairwise
    };
    Some(match key {
        0x0ea0_f800 | 0x0ef8_f800 | 0x2ea0_f800 | 0x2ef8_f800 => Sign,
        0x2ea1_f800 | 0x2ef9_f800 => Root,
        0x0ea1_d800 | 0x0ef9_d800 => Reciprocal,
        0x2ea1_d800 | 0x2ef9_d800 => RootEstimate,
        0x0ea1_f800 | 0x0ef9_f800 => Exponent,
        0x0e20_fc00 | 0x0e40_3c00 | 0x0ea0_fc00 | 0x0ec0_3c00 => Correction,
        0x0e20_d400 | 0x0e40_1400 | 0x0ea0_d400 | 0x0ec0_1400 | 0x2ea0_d400 | 0x2ec0_1400
        | 0x0e20_dc00 | 0x0e40_1c00 | 0x2e20_dc00 | 0x2e40_1c00 => Binary,
        0x2e20_fc00 | 0x2e40_3c00 => Divide,
        0x0e20_cc00 | 0x0e40_0c00 | 0x0ea0_cc00 | 0x0ec0_0c00 => Product,
        0x0e20_e400 | 0x0e40_2400 | 0x2e20_e400 | 0x2e40_2400 | 0x2ea0_e400 | 0x2ec0_2400
        | 0x2e20_ec00 | 0x2e40_2c00 | 0x2ea0_ec00 | 0x2ec0_2c00 => Compare,
        0x0ea0_c800 | 0x0ef8_c800 | 0x0ea0_d800 | 0x0ef8_d800 | 0x0ea0_e800 | 0x0ef8_e800
        | 0x2ea0_c800 | 0x2ef8_c800 | 0x2ea0_d800 | 0x2ef8_d800 => Zero,
        0x2e20_d400 | 0x2e40_1400 | 0x0e30_d800 | 0x2e30_d800 => Pair,
        // The number variants select a numeric operand in preference to a quiet NaN.
        0x0e20_f400 | 0x0e40_3400 | 0x0ea0_f400 | 0x0ec0_3400 => MinMax(Elementwise, false),
        0x0e20_c400 | 0x0e40_0400 | 0x0ea0_c400 | 0x0ec0_0400 => MinMax(Elementwise, true),
        0x2e20_f400 | 0x2e40_3400 | 0x2ea0_f400 | 0x2ec0_3400 => MinMax(Pairwise, false),
        0x2e20_c400 | 0x2e40_0400 | 0x2ea0_c400 | 0x2ec0_0400 => MinMax(Pairwise, true),
        0x0e30_f800 | 0x0eb0_f800 | 0x2e30_f800 | 0x2eb0_f800 => MinMax(reduction, false),
        0x0e30_c800 | 0x0eb0_c800 | 0x2e30_c800 | 0x2eb0_c800 => MinMax(reduction, true),
        _ => return None,
    })
}

/// Inspect fixed-width Advanced SIMD arithmetic, comparison, estimates,
/// pairwise and across-vector reductions. For other FP families see
/// [scalar::status] and [fp_conversion]. Returns `None` for unrelated
/// instructions. Unavailable forms describe nominal dependencies only.
pub fn fp_arithmetic(i: &Instruction<'_>) -> Option<FpArithmetic> {
    use FpLayout::*;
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
    let element_bits = src.element_bits() as u8;
    let source_lanes = src.lanes() as u8;
    let result_lanes = dst.lanes() as u8;
    let layout = match kind {
        Pair => Pairwise,
        MinMax(layout, _) => layout,
        _ => Elementwise,
    };
    if dst.element_bits() != src.element_bits()
        || !matches!(element_bits, 16 | 32 | 64)
        || (layout == Elementwise && dst != src)
    {
        return None;
    }
    let indexed = i.code & (1 << 24) != 0;
    let compare_zero = matches!(kind, Zero);
    let unary = matches!(kind, Sign | Root | Reciprocal | RootEstimate | Exponent)
        || (layout != Elementwise && result_lanes == 1);
    let indexed_lane = match (other, lane) {
        (Reg(r), Imm(index)) if indexed => {
            let other = fp_register(r)?.0;
            if other.element_bits() != src.element_bits() || index >= u64::from(other.lanes()) {
                return None;
            }
            Some(index as u8)
        }
        (Reg(r), Operand::None)
            if !indexed && !unary && !compare_zero && fp_register(r)?.0 == src =>
        {
            None
        }
        (Imm(0), Operand::None) if compare_zero => None,
        (Operand::None, Operand::None) if unary => None,
        _ => return None,
    };
    let half = element_bits == 16;
    let feature = if half { FP16 } else { 0 };
    let input = input_flags(half);
    let rounded = input | OFC | UFC | IXC;
    let fpsr_may_set = match kind {
        Sign => 0,
        Root => input | IXC,
        Reciprocal | Divide => rounded | DZC,
        RootEstimate => input | DZC,
        // The gap between a finite product and 2 or 3 (unless exactly
        // equal) exceeds the normal/subnormal boundary for S and D,
        // even after halving the reciprocal square root correction.
        Correction if !half => input | OFC | IXC,
        Correction | Binary | Product | Pair => rounded,
        // A selected S/D subnormal can flush under effective AH and FZ.
        MinMax(_, true) if !half => input | UFC | IXC,
        MinMax(_, _) | Compare | Zero | Exponent => input,
    };
    let merge_operand = if source_lanes == 1 {
        match kind {
            Product | Reciprocal | RootEstimate | Exponent => Some(0),
            Binary | Correction => Some(1),
            Compare => Some(2),
            _ => None,
        }
    } else {
        None
    };
    Some(FpArithmetic {
        status: Status {
            options: feature,
            available: i.available && i.profile.options & (NO_FP | NO_ASIMD | feature) == feature,
            fpcr_read: FpcrRead::Always,
            fpsr_may_set,
            merge_operand,
        },
        registers: effects(i)?,
        layout,
        element_bits,
        source_lanes,
        result_lanes,
        indexed_lane,
        accumulator: matches!(kind, Product),
        compare_zero,
    })
}
