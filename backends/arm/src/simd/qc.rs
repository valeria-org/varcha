//! A64 fixed-width SIMD saturation. FPSR.QC is separate from arithmetic NZCV.
use super::*;

/// Cumulative saturation bit in FPSR. An instruction can set it, never clear it.
pub const FPSR_QC: u32 = 1 << 27;

/// Nominal effects of a saturating Advanced SIMD operation. Scalar operations
/// use lane zero. The first source is operand 1, even for accumulators.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Saturation {
    /// Required extra option in addition to Advanced SIMD. Zero or [RDM].
    pub options: u64,
    /// Whether the decoding profile provides the form, Advanced SIMD and
    /// [`Saturation::options`].
    pub available: bool,
    /// Backing registers read and written.
    pub registers: Effects,
    /// [FPSR_QC] if saturation is possible, zero when it is ruled out.
    /// The mask is conservative and independent of profile availability.
    pub fpsr_may_set: u32,
    /// Element width of the first source, operand 1, in bits.
    pub source_bits: u8,
    /// Element width of the destination, in bits.
    pub result_bits: u8,
    /// Number of arithmetic results, excluding any preserved low half.
    pub lanes: u8,
    /// First source lane consumed. Nonzero on widening high-half forms.
    pub source_start: u8,
    /// First result lane written. A nonzero value preserves the low 64 bits.
    pub result_start: u8,
    /// Lane selected in the last register operand of by-element operations.
    pub indexed_lane: Option<u8>,
    /// Operand zero supplies an arithmetic input, separate from preserving lanes.
    pub accumulator: bool,
}

enum Kind {
    Ordinary,
    Subtract,
    AddSigned,
    Left,
    NarrowRight,
    Rdm,
}

// The decoded form ID retains selector bits and the register arrangement.
// Classify it independently of the display mnemonic and the original bytes.
fn classify(code: u32) -> Option<Kind> {
    use Kind::*;
    let unsigned = code & (1 << 29) != 0;
    match code >> 24 {
        0x0e | 0x2e | 0x4e | 0x6e | 0x5e | 0x7e => {
            // Ignore Q, U, scalar and size. U distinguishes XTN from SQXTUN.
            match code & 0x8f3f_ffff {
                0x0e20_0c00 | 0x0e20_4c00 | 0x0e20_5c00 | 0x0e20_b400 | 0x0e20_7800
                | 0x0e21_4800 => Some(Ordinary),
                0x0e20_2c00 => Some(Subtract),
                0x0e20_3800 => Some(if unsigned { AddSigned } else { Ordinary }),
                0x0e21_2800 if unsigned => Some(Ordinary),
                0x0e20_9000 | 0x0e20_b000 | 0x0e20_d000 if !unsigned => Some(Ordinary),
                0x0e00_8400 | 0x0e00_8c00 if unsigned => Some(Rdm),
                _ => None,
            }
        }
        0x0f | 0x2f | 0x4f | 0x6f | 0x5f | 0x7f if code & 0x400 == 0 => {
            // By element. SQRDMULH and SQRDMLAH differ by U.
            match code & 0xaf3f_ffff {
                0x0f00_3000 | 0x0f00_7000 | 0x0f00_b000 | 0x0f00_c000 | 0x0f00_d000 => {
                    Some(Ordinary)
                }
                0x2f00_d000 | 0x2f00_f000 => Some(Rdm),
                _ => None,
            }
        }
        0x0f | 0x2f | 0x4f | 0x6f | 0x5f | 0x7f => {
            // Shift IDs keep the width in immh:immb. A zero immh can
            // select an unrelated modified-immediate operation instead.
            if !matches!(code >> 16 & 255, 8 | 16 | 32 | 64) {
                return None;
            }
            match code & 0xffff {
                0x6400 | 0x8400 | 0x8c00 if unsigned => Some(Ordinary),
                0x7400 => Some(Left),
                0x9400 => Some(NarrowRight),
                0x9c00 => Some(Ordinary),
                _ => None,
            }
        }
        _ => None,
    }
}

impl Op {
    /// Check a canonical form ID before constructing a saturating SIMD operation.
    /// The regular decoder validates the arrangement and selector together.
    pub fn saturating(code: u32) -> Option<Self> {
        classify(code)?;
        Self::canonical(code)
    }
}

/// Query a decoded or assembled A64 saturating SIMD operation. Returns
/// `None` for unrelated instructions, including scalable vectors. Unavailable
/// forms expose nominal dependencies only. FPSR.QC accumulates across
/// instructions, so saturation of any result preserves or sets the bit.
pub fn saturation(i: &Instruction<'_>) -> Option<Saturation> {
    if i.profile.target != Target::Arm || i.profile.mode != 64 {
        return None;
    }
    let kind = classify(i.code)?;
    let [Reg(d), Reg(n), other, lane, Operand::None] = i.operands else {
        return None;
    };
    let (dst, _) = fp_register(d)?;
    let (src, _) = fp_register(n)?;
    let result_bits = dst.element_bits() as u8;
    let lanes = src.lanes().min(dst.lanes());
    let result_start = dst.lanes() - lanes;
    let indexed_lane = match (other, lane) {
        (Reg(r), Imm(index)) if index < u64::from(fp_register(r)?.0.lanes()) => Some(index as u8),
        (_, Operand::None) => None,
        _ => return None,
    };
    let feature = if matches!(kind, Kind::Rdm) { RDM } else { 0 };
    let may_set = match kind {
        Kind::Subtract => other != Reg(n),
        // For USQADD with D == N, adding both interpretations of the
        // same bits always produces an in-range unsigned result.
        Kind::AddSigned => d != n,
        Kind::Left => other != Imm(0),
        // Right shifting by the destination width always fits without
        // rounding or a signed-to-unsigned conversion.
        Kind::NarrowRight => other != Imm(u64::from(result_bits)),
        _ => true,
    };
    Some(Saturation {
        options: feature,
        available: i.available && i.profile.options & (NO_FP | NO_ASIMD | feature) == feature,
        registers: effects(i)?,
        fpsr_may_set: if may_set { FPSR_QC } else { 0 },
        source_bits: src.element_bits() as u8,
        result_bits,
        lanes: lanes as u8,
        source_start: (src.lanes() - lanes) as u8,
        result_start: result_start as u8,
        indexed_lane,
        accumulator: result_start == 0 && i.effects.reads & 1 != 0,
    })
}
