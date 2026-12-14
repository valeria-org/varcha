//! Fixed-width Advanced SIMD BF16 products and complex arithmetic.
use super::*;
use scalar::{
    FpcrRead, Status,
    control::input_flags,
    fpsr::{IXC, OFC, UFC},
};

/// Lanes consumed to produce a single result element. Bit k selects lane k
/// in that operand, even when two operands use the same physical register.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct FpLaneInputs {
    /// Previous destination (the accumulator).
    pub vd: u8,
    /// First source.
    pub vn: u8,
    /// Second source.
    pub vm: u8,
}

/// Fixed-width BF16 inputs accumulated into single-precision results.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Bf16Op {
    /// Adjacent pairs of input elements.
    Dot = 0,
    /// Two by two matrix of four-term dot products.
    Matrix = 1,
    /// Even input lanes. Indexed Vm selects a single element directly.
    Bottom = 2,
    /// Odd input lanes. Indexed Vm selects a single element directly.
    Top = 3,
}

/// Nominal dependencies of a fixed-width BF16 product, from [`fp_bf16`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FpBf16 {
    /// Feature, availability, FPCR use and possible cumulative exceptions.
    pub status: Status,
    /// Backing registers read and written.
    pub registers: Effects,
    /// The kind of product.
    pub operation: Bf16Op,
    /// Number of 32-bit results.
    pub result_lanes: u8,
    /// Encoded Vm index. This selects a pair on BFDOT and one element on BFMLAL.
    pub indexed_lane: Option<u8>,
    /// Input masks by result lane. Unused entries are zero. Vd uses 32-bit
    /// lanes and Vn and Vm use 16-bit lanes.
    pub inputs: [FpLaneInputs; 4],
}

/// Nominal dependencies of a fixed-width FCADD or FCMLA, from
/// [`fp_complex`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FpComplex {
    /// Feature, availability, FPCR use and possible cumulative exceptions.
    pub status: Status,
    /// Backing registers read and written.
    pub registers: Effects,
    /// Rotation in degrees.
    pub rotation: u16,
    /// Size of a single real or imaginary component.
    pub element_bits: u8,
    /// Number of components, twice the number of complex values.
    pub result_lanes: u8,
    /// Selected pair of Vm components on indexed FCMLA.
    pub indexed_lane: Option<u8>,
    /// True for FCMLA, false for FCADD.
    pub accumulator: bool,
    /// Input masks by result component. Unused entries are zero.
    pub inputs: [FpLaneInputs; 8],
}

fn status(i: &Instruction<'_>, feature: u64, flags: u8) -> Status {
    Status {
        options: feature,
        available: i.available && i.profile.options & (NO_FP | NO_ASIMD | feature) == feature,
        fpcr_read: FpcrRead::Always,
        fpsr_may_set: flags,
        merge_operand: None,
    }
}

/// Query fixed-width BFDOT, BFMMLA, BFMLALB and BFMLALT, including
/// by-element forms. For BFCVTN see [fp_conversion]. Unavailable forms
/// describe nominal dependencies only. Unrelated instructions return `None`.
pub fn fp_bf16(i: &Instruction<'_>) -> Option<FpBf16> {
    use Bf16Op::*;
    use FpView::*;
    if i.profile.target != Target::Arm || i.profile.mode != 64 {
        return None;
    }
    let (operation, dst, src) = match i.code {
        0x2e40_fc00 | 0x0f40_f000 => (Dot, V2S, V4H),
        0x6e40_fc00 | 0x4f40_f000 => (Dot, V4S, V8H),
        0x6e40_ec00 => (Matrix, V4S, V8H),
        0x2ec0_fc00 | 0x0fc0_f000 => (Bottom, V4S, V8H),
        0x6ec0_fc00 | 0x4fc0_f000 => (Top, V4S, V8H),
        _ => return None,
    };
    let [Reg(d), Reg(n), Reg(m), lane, Operand::None] = i.operands else {
        return None;
    };
    if fp_register(d)?.0 != dst || fp_register(n)?.0 != src {
        return None;
    }
    let indexed_lane = match (lane, i.code & (1 << 24) != 0, fp_register(m)?) {
        (Operand::None, false, (v, _)) if v == src => None,
        (Imm(index @ 0..=3), true, (V8H, _)) if operation == Dot => Some(index as u8),
        (Imm(index @ 0..=7), true, (V8H, 0..=15)) if operation != Dot => Some(index as u8),
        _ => return None,
    };
    let mut inputs = [FpLaneInputs::default(); 4];
    let result_lanes = dst.lanes() as u8;
    for k in 0..result_lanes {
        let (vn, vm) = match operation {
            Dot => (3 << (2 * k), 3 << (2 * indexed_lane.unwrap_or(k))),
            Matrix => (15 << (4 * (k / 2)), 15 << (4 * (k % 2))),
            Bottom | Top => {
                let j = 2 * k + u8::from(operation == Top);
                (1 << j, 1 << indexed_lane.unwrap_or(j))
            }
        };
        inputs[k as usize] = FpLaneInputs { vd: 1 << k, vn, vm };
    }
    // Both standard and extended BFDotAdd suppress cumulative exceptions.
    // BFMLAL widens to S before accumulation. Effective AH can suppress
    // exceptions on that path, so this is a union across control settings.
    let flags = match operation {
        Dot | Matrix => 0,
        Top | Bottom => input_flags(false) | OFC | UFC | IXC,
    };
    Some(FpBf16 {
        status: status(i, BF16, flags),
        registers: effects(i)?,
        operation,
        result_lanes,
        indexed_lane,
        inputs,
    })
}

/// Query fixed-width FCADD and FCMLA dependencies, including the selected
/// component of Vn, rotation of Vm and any broadcast. Unavailable forms
/// describe nominal dependencies only. Unrelated instructions return `None`.
pub fn fp_complex(i: &Instruction<'_>) -> Option<FpComplex> {
    use FpView::*;
    if i.profile.target != Target::Arm || i.profile.mode != 64 {
        return None;
    }
    let view = match i.code {
        0x2e40_c400 | 0x2e40_e400 | 0x2f40_1000 => V4H,
        0x6e40_c400 | 0x6e40_e400 | 0x6f40_1000 => V8H,
        0x2e80_c400 | 0x2e80_e400 => V2S,
        0x6e80_c400 | 0x6e80_e400 | 0x6f80_1000 => V4S,
        0x6ec0_c400 | 0x6ec0_e400 => V2D,
        _ => return None,
    };
    let [Reg(d), Reg(n), Reg(m), Imm(arg), last] = i.operands else {
        return None;
    };
    if fp_register(d)?.0 != view || fp_register(n)?.0 != view {
        return None;
    }
    let accumulator = i.code & 0x2000 == 0;
    let (indexed_lane, rotation) = match (last, i.code & (1 << 24) != 0, fp_register(m)?.0) {
        (Operand::None, false, v) if v == view => (None, arg),
        (Imm(angle), true, v)
            if arg < u64::from(view.lanes() / 2) && v == (if view == V4H { V8H } else { view }) =>
        {
            (Some(arg as u8), angle)
        }
        _ => return None,
    };
    if !matches!(rotation, 90 | 270) && !(accumulator && matches!(rotation, 0 | 180)) {
        return None;
    }
    let swap = (rotation % 180 != 0) as u8;
    let mut inputs = [FpLaneInputs::default(); 8];
    let result_lanes = view.lanes() as u8;
    for k in 0..result_lanes {
        // FCMLA uses one Vn component for both results of each complex
        // pair. FCADD uses the corresponding component for each result.
        let n = if accumulator { (k & !1) | swap } else { k };
        let m = 2 * indexed_lane.unwrap_or(k / 2) + ((k % 2) ^ swap);
        inputs[k as usize] = FpLaneInputs {
            vd: if accumulator { 1 << k } else { 0 },
            vn: 1 << n,
            vm: 1 << m,
        };
    }
    let half = view.element_bits() == 16;
    let feature = FCMA | if half { FP16 } else { 0 };
    Some(FpComplex {
        status: status(i, feature, input_flags(half) | OFC | UFC | IXC),
        registers: effects(i)?,
        rotation: rotation as u16,
        element_bits: view.element_bits() as u8,
        result_lanes,
        indexed_lane,
        accumulator,
        inputs,
    })
}
