//! Independently enumerated AVX10 bit matrix and butterfly instructions.
use super::*;

/// Additional CPUID.24H.1:ECX features beyond the AVX10 base flag.
/// These are independent of the reported AVX10 version.
pub(crate) const fn extension(op: u16, g: u8) -> u64 {
    match (op, g) {
        (0xf80, 0 | 4) | (0xf81, 0) => AVX10_BMM,
        (0xbdc, 13) => AVX10_BFLY,
        _ => 0,
    }
}

/// AVX10 BMM. Both multiply-accumulates operate on one or two matrices.
/// The unary byte-wise bit reversal also admits XMM and writemasks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Bmm {
    /// VBMACOR16X16X16 (EVEX NP map 6 80 W0): 16×16 bit-matrix multiply-accumulate
    /// that combines with OR. YMM or ZMM only. Needs `AVX10_BMM`.
    MacOr,
    /// VBMACXOR16X16X16 (EVEX NP map 6 80 W1): 16×16 bit-matrix multiply-accumulate
    /// that combines with XOR. YMM or ZMM only. Needs `AVX10_BMM`.
    MacXor,
    /// VBITREV (EVEX NP map 6 81 W0): reverse the bits of each byte. Accepts XMM,
    /// YMM and ZMM and a writemask. Needs `AVX10_BMM`.
    BitReverse,
}

#[cfg(feature = "encode")]
impl Bmm {
    /// Use Intel operand order. The first operand of a multiply-accumulate
    /// provides the old accumulator and receives the updated value.
    pub fn build(
        self,
        p: Profile,
        bits: u16,
        ops: &[Operand<'_>],
        options: EvexOptions,
    ) -> Result<Instruction<'static>> {
        if !matches!(bits, 128 | 256 | 512) {
            return Err(Error::Operand);
        }
        let (op, g) = match self {
            Self::MacOr => (0xf80, 0),
            Self::MacXor => (0xf80, 4),
            Self::BitReverse => (0xf81, 0),
        };
        construct::make(p, op, g, (bits / 8) as u8, options.modifiers()?, ops)
    }
}

/// Immediate control of VPMLDSABFLYDQ. Selectors keep the bit-field values
/// specified by Intel 319433-063. A nonzero reserved field is preserved.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BflyControl {
    /// Twiddle selection, `imm8[1:0]`.
    pub twiddle_select: u8,
    /// Source pairing, `imm8[3:2]`. Values 2 and 3 use only the second
    /// vector for both inputs, without reading the old destination.
    pub pair_select: u8,
    /// True for Gentleman-Sande and false for Cooley-Tukey.
    pub gentleman_sande: bool,
    /// Reserved field `imm8[7:5]`, shifted to 0..=7.
    pub reserved: u8,
}

/// Read the operand even after an edit, without consulting the original bytes.
pub fn bfly_control(i: &Instruction<'_>) -> Option<BflyControl> {
    if i.profile.target != Target::X86
        || i.modifiers & EVEX == 0
        || extension(forms::key(i.code), ((i.code >> 10) & 15) as u8) != AVX10_BFLY
    {
        return None;
    }
    let byte = match i.operands[3] {
        Operand::Imm(v) => u8::try_from(v).ok()?,
        Operand::Signed(v) => i8::try_from(v).ok()? as u8,
        _ => return None,
    };
    Some(BflyControl {
        twiddle_select: byte & 3,
        pair_select: (byte >> 2) & 3,
        gentleman_sande: byte & 16 != 0,
        reserved: byte >> 5,
    })
}

/// VPMLDSABFLYDQ. The third source is the vector or full-width memory
/// operand supplying twiddle factors. Bits 7:5 of the immediate are reserved.
#[cfg(feature = "encode")]
pub fn vpmldsabflydq(
    p: Profile,
    dst: Register,
    src: Register,
    twiddles: Operand<'_>,
    control: u8,
) -> Result<Instruction<'static>> {
    construct::make(
        p,
        0xbdc,
        13,
        (dst.bits() / 8) as u8,
        EVEX,
        &[
            dst.operand(),
            src.operand(),
            twiddles,
            Operand::Imm(control.into()),
        ],
    )
}
