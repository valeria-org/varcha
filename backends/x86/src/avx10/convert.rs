//! FP8 packing, half conversion and saturating integer conversions.
use super::*;
use forms::{Form, Slot};

/// The width passed to `AvxConvert::build` is the encoded vector length.
/// Bias inputs and both packed sources use the full length. Narrow FP8
/// destinations use at least an XMM register even for eight output bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AvxConvert {
    /// VCVT2PH2BF8 (EVEX F2 0F38 74 W0): convert two FP16 sources to BF8 and pack
    /// them into one destination.
    Cvt2ph2bf8,
    /// VCVT2PH2BF8S (EVEX F2 map 5 74 W0): VCVT2PH2BF8 with saturation.
    Cvt2ph2bf8s,
    /// VCVT2PH2HF8 (EVEX F2 map 5 18 W0): convert two FP16 sources to HF8 and pack
    /// them into one destination.
    Cvt2ph2hf8,
    /// VCVT2PH2HF8S (EVEX F2 map 5 1B W0): VCVT2PH2HF8 with saturation.
    Cvt2ph2hf8s,
    /// VCVTBIASPH2BF8 (EVEX NP 0F38 74 W0): convert FP16 to BF8 with a per-element
    /// rounding bias, in a half-width destination.
    Cvtbiasph2bf8,
    /// VCVTBIASPH2BF8S (EVEX NP map 5 74 W0): VCVTBIASPH2BF8 with saturation.
    Cvtbiasph2bf8s,
    /// VCVTBIASPH2HF8 (EVEX NP map 5 18 W0): convert FP16 to HF8 with a per-element
    /// rounding bias, in a half-width destination.
    Cvtbiasph2hf8,
    /// VCVTBIASPH2HF8S (EVEX NP map 5 1B W0): VCVTBIASPH2HF8 with saturation.
    Cvtbiasph2hf8s,
    /// VCVTPH2BF8 (EVEX F3 0F38 74 W0): convert FP16 to BF8 in a half-width
    /// destination.
    Cvtph2bf8,
    /// VCVTPH2BF8S (EVEX F3 map 5 74 W0): VCVTPH2BF8 with saturation.
    Cvtph2bf8s,
    /// VCVTPH2HF8 (EVEX F3 map 5 18 W0): convert FP16 to HF8 in a half-width
    /// destination.
    Cvtph2hf8,
    /// VCVTPH2HF8S (EVEX F3 map 5 1B W0): VCVTPH2HF8 with saturation.
    Cvtph2hf8s,
    /// VCVTHF82PH (EVEX F2 map 5 1E W0): widen HF8 from a half-width source to FP16.
    Cvthf82ph,
    /// VCVT2PS2PHX (EVEX 66 0F38 67 W0): convert two single precision sources to
    /// FP16 and pack them into one destination.
    Cvt2ps2phx,
    /// VCVTBF162IBS (EVEX F2 map 5 69 W0): convert BF16 to signed 8-bit integers
    /// with saturation, one result per element.
    Cvtbf162ibs,
    /// VCVTBF162IUBS (EVEX F2 map 5 6B W0): convert BF16 to unsigned 8-bit integers
    /// with saturation, one result per element.
    Cvtbf162iubs,
    /// VCVTTBF162IBS (EVEX F2 map 5 68 W0): VCVTBF162IBS with truncation.
    Cvttbf162ibs,
    /// VCVTTBF162IUBS (EVEX F2 map 5 6A W0): VCVTBF162IUBS with truncation.
    Cvttbf162iubs,
    /// VCVTPH2IBS (EVEX NP map 5 69 W0): convert FP16 to signed 8-bit integers with
    /// saturation, one result per element.
    Cvtph2ibs,
    /// VCVTPH2IUBS (EVEX NP map 5 6B W0): convert FP16 to unsigned 8-bit integers
    /// with saturation, one result per element.
    Cvtph2iubs,
    /// VCVTTPH2IBS (EVEX NP map 5 68 W0): VCVTPH2IBS with truncation.
    Cvttph2ibs,
    /// VCVTTPH2IUBS (EVEX NP map 5 6A W0): VCVTPH2IUBS with truncation.
    Cvttph2iubs,
    /// VCVTPS2IBS (EVEX 66 map 5 69 W0): convert single precision to signed 8-bit
    /// integers with saturation, one result per element.
    Cvtps2ibs,
    /// VCVTPS2IUBS (EVEX 66 map 5 6B W0): convert single precision to unsigned
    /// 8-bit integers with saturation, one result per element.
    Cvtps2iubs,
    /// VCVTTPS2IBS (EVEX 66 map 5 68 W0): VCVTPS2IBS with truncation.
    Cvttps2ibs,
    /// VCVTTPS2IUBS (EVEX 66 map 5 6A W0): VCVTPS2IUBS with truncation.
    Cvttps2iubs,
    /// VCVT2BF162BF8 (EVEX F2 0F38 74 W1): convert two BF16 sources to BF8 and pack
    /// them into one destination. AVX10.3; see `AVX10-3.md`.
    Cvt2bf162bf8,
    /// VCVT2BF162BF8S (EVEX F2 map 5 74 W1): VCVT2BF162BF8 with saturation.
    Cvt2bf162bf8s,
    /// VCVT2BF162HF8 (EVEX F2 map 5 18 W1): convert two BF16 sources to HF8 and pack
    /// them into one destination.
    Cvt2bf162hf8,
    /// VCVT2BF162HF8S (EVEX F2 map 5 1B W1): VCVT2BF162HF8 with saturation.
    Cvt2bf162hf8s,
    /// VCVT2BF162UF8 (EVEX F2 map 5 16 W1): convert two BF16 sources to UF8 and pack
    /// them into one destination.
    Cvt2bf162uf8,
    /// VCVT2BF162UF8S (EVEX F2 map 5 17 W1): VCVT2BF162UF8 with saturation.
    Cvt2bf162uf8s,
    /// VCVTBIASBF162BF8 (EVEX NP 0F38 74 W1): convert BF16 to BF8 with a per-element
    /// rounding bias, in a half-width destination.
    Cvtbiasbf162bf8,
    /// VCVTBIASBF162BF8S (EVEX NP map 5 74 W1): VCVTBIASBF162BF8 with saturation.
    Cvtbiasbf162bf8s,
    /// VCVTBIASBF162HF8 (EVEX NP map 5 18 W1): convert BF16 to HF8 with a per-element
    /// rounding bias, in a half-width destination.
    Cvtbiasbf162hf8,
    /// VCVTBIASBF162HF8S (EVEX NP map 5 1B W1): VCVTBIASBF162HF8 with saturation.
    Cvtbiasbf162hf8s,
    /// VCVTBF162BF8 (EVEX F3 0F38 74 W1): convert BF16 to BF8 in a half-width
    /// destination.
    Cvtbf162bf8,
    /// VCVTBF162BF8S (EVEX F3 map 5 74 W1): VCVTBF162BF8 with saturation.
    Cvtbf162bf8s,
    /// VCVTBF162HF8 (EVEX F3 map 5 18 W1): convert BF16 to HF8 in a half-width
    /// destination.
    Cvtbf162hf8,
    /// VCVTBF162HF8S (EVEX F3 map 5 1B W1): VCVTBF162HF8 with saturation.
    Cvtbf162hf8s,
    /// VCVTBF162UF8 (EVEX F3 map 5 16 W1): convert BF16 to UF8 in a half-width
    /// destination.
    Cvtbf162uf8,
    /// VCVTBF162UF8S (EVEX F3 map 5 17 W1): VCVTBF162UF8 with saturation.
    Cvtbf162uf8s,
    /// VCVTBF82BF16 (EVEX F2 map 5 1F W1): widen BF8 from a half-width source to
    /// BF16.
    Cvtbf82bf16,
    /// VCVTHF82BF16 (EVEX F2 map 5 1F W0): widen HF8 from a half-width source to
    /// BF16.
    Cvthf82bf16,
}

#[derive(Clone, Copy)]
enum Shape {
    Full,
    Bias,
    Narrow,
    Widen,
    Integer,
}

impl AvxConvert {
    #[cfg(feature = "format")]
    pub(crate) fn narrow(self) -> bool {
        matches!(self.descriptor().3, Shape::Narrow)
    }

    /// Identify the selected conversion independently of its feature gates.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        if i.profile.target != Target::X86 || i.modifiers & EVEX == 0 {
            return None;
        }
        Self::fields(forms::key(i.code), ((i.code >> 10) & 15) as u8)
    }

    fn fields(op: u16, g: u8) -> Option<Self> {
        use AvxConvert::*;
        Some(match (op, g) {
            (0x774, 11) => Cvt2ph2bf8,
            (0xe74, 3) => Cvt2ph2bf8s,
            (0xe18, 3) => Cvt2ph2hf8,
            (0xe1b, 3) => Cvt2ph2hf8s,
            (0x774, 8) => Cvtbiasph2bf8,
            (0xe74, 0) => Cvtbiasph2bf8s,
            (0xe18, 0) => Cvtbiasph2hf8,
            (0xe1b, 0) => Cvtbiasph2hf8s,
            (0x774, 10) => Cvtph2bf8,
            (0xe74, 2) => Cvtph2bf8s,
            (0xe18, 2) => Cvtph2hf8,
            (0xe1b, 2) => Cvtph2hf8s,
            (0xe1e, 3) => Cvthf82ph,
            (0x767, 9) => Cvt2ps2phx,
            (0xe69, 3) => Cvtbf162ibs,
            (0xe6b, 3) => Cvtbf162iubs,
            (0xe68, 3) => Cvttbf162ibs,
            (0xe6a, 3) => Cvttbf162iubs,
            (0xe69, 0) => Cvtph2ibs,
            (0xe6b, 0) => Cvtph2iubs,
            (0xe68, 0) => Cvttph2ibs,
            (0xe6a, 0) => Cvttph2iubs,
            (0xe69, 1) => Cvtps2ibs,
            (0xe6b, 1) => Cvtps2iubs,
            (0xe68, 1) => Cvttps2ibs,
            (0xe6a, 1) => Cvttps2iubs,
            (0x774, 15) => Cvt2bf162bf8,
            (0xe74, 7) => Cvt2bf162bf8s,
            (0xe18, 7) => Cvt2bf162hf8,
            (0xe1b, 7) => Cvt2bf162hf8s,
            (0xe16, 7) => Cvt2bf162uf8,
            (0xe17, 7) => Cvt2bf162uf8s,
            (0x774, 12) => Cvtbiasbf162bf8,
            (0xe74, 4) => Cvtbiasbf162bf8s,
            (0xe18, 4) => Cvtbiasbf162hf8,
            (0xe1b, 4) => Cvtbiasbf162hf8s,
            (0x774, 14) => Cvtbf162bf8,
            (0xe74, 6) => Cvtbf162bf8s,
            (0xe18, 6) => Cvtbf162hf8,
            (0xe1b, 6) => Cvtbf162hf8s,
            (0xe16, 6) => Cvtbf162uf8,
            (0xe17, 6) => Cvtbf162uf8s,
            (0xe1f, 7) => Cvtbf82bf16,
            (0xe1f, 3) => Cvthf82bf16,
            _ => return None,
        })
    }

    fn descriptor(self) -> (u16, u8, &'static str, Shape) {
        use AvxConvert::*;
        use Shape::*;
        match self {
            Cvt2ph2bf8 => (0x774, 11, "vcvt2ph2bf8", Full),
            Cvt2ph2bf8s => (0xe74, 3, "vcvt2ph2bf8s", Full),
            Cvt2ph2hf8 => (0xe18, 3, "vcvt2ph2hf8", Full),
            Cvt2ph2hf8s => (0xe1b, 3, "vcvt2ph2hf8s", Full),
            Cvtbiasph2bf8 => (0x774, 8, "vcvtbiasph2bf8", Bias),
            Cvtbiasph2bf8s => (0xe74, 0, "vcvtbiasph2bf8s", Bias),
            Cvtbiasph2hf8 => (0xe18, 0, "vcvtbiasph2hf8", Bias),
            Cvtbiasph2hf8s => (0xe1b, 0, "vcvtbiasph2hf8s", Bias),
            Cvtph2bf8 => (0x774, 10, "vcvtph2bf8", Narrow),
            Cvtph2bf8s => (0xe74, 2, "vcvtph2bf8s", Narrow),
            Cvtph2hf8 => (0xe18, 2, "vcvtph2hf8", Narrow),
            Cvtph2hf8s => (0xe1b, 2, "vcvtph2hf8s", Narrow),
            Cvthf82ph => (0xe1e, 3, "vcvthf82ph", Widen),
            Cvt2ps2phx => (0x767, 9, "vcvt2ps2phx", Full),
            Cvtbf162ibs => (0xe69, 3, "vcvtbf162ibs", Integer),
            Cvtbf162iubs => (0xe6b, 3, "vcvtbf162iubs", Integer),
            Cvttbf162ibs => (0xe68, 3, "vcvttbf162ibs", Integer),
            Cvttbf162iubs => (0xe6a, 3, "vcvttbf162iubs", Integer),
            Cvtph2ibs => (0xe69, 0, "vcvtph2ibs", Integer),
            Cvtph2iubs => (0xe6b, 0, "vcvtph2iubs", Integer),
            Cvttph2ibs => (0xe68, 0, "vcvttph2ibs", Integer),
            Cvttph2iubs => (0xe6a, 0, "vcvttph2iubs", Integer),
            Cvtps2ibs => (0xe69, 1, "vcvtps2ibs", Integer),
            Cvtps2iubs => (0xe6b, 1, "vcvtps2iubs", Integer),
            Cvttps2ibs => (0xe68, 1, "vcvttps2ibs", Integer),
            Cvttps2iubs => (0xe6a, 1, "vcvttps2iubs", Integer),
            Cvt2bf162bf8 => (0x774, 15, "vcvt2bf162bf8", Full),
            Cvt2bf162bf8s => (0xe74, 7, "vcvt2bf162bf8s", Full),
            Cvt2bf162hf8 => (0xe18, 7, "vcvt2bf162hf8", Full),
            Cvt2bf162hf8s => (0xe1b, 7, "vcvt2bf162hf8s", Full),
            Cvt2bf162uf8 => (0xe16, 7, "vcvt2bf162uf8", Full),
            Cvt2bf162uf8s => (0xe17, 7, "vcvt2bf162uf8s", Full),
            Cvtbiasbf162bf8 => (0x774, 12, "vcvtbiasbf162bf8", Bias),
            Cvtbiasbf162bf8s => (0xe74, 4, "vcvtbiasbf162bf8s", Bias),
            Cvtbiasbf162hf8 => (0xe18, 4, "vcvtbiasbf162hf8", Bias),
            Cvtbiasbf162hf8s => (0xe1b, 4, "vcvtbiasbf162hf8s", Bias),
            Cvtbf162bf8 => (0x774, 14, "vcvtbf162bf8", Narrow),
            Cvtbf162bf8s => (0xe74, 6, "vcvtbf162bf8s", Narrow),
            Cvtbf162hf8 => (0xe18, 6, "vcvtbf162hf8", Narrow),
            Cvtbf162hf8s => (0xe1b, 6, "vcvtbf162hf8s", Narrow),
            Cvtbf162uf8 => (0xe16, 6, "vcvtbf162uf8", Narrow),
            Cvtbf162uf8s => (0xe17, 6, "vcvtbf162uf8s", Narrow),
            Cvtbf82bf16 => (0xe1f, 7, "vcvtbf82bf16", Widen),
            Cvthf82bf16 => (0xe1f, 3, "vcvthf82bf16", Widen),
        }
    }

    /// Build in Intel operand order. `bits` is the encoded vector length: 128, 256
    /// or 512. `options` supplies the writemask, zeroing and broadcast.
    ///
    /// Returns [`Error::Operand`] for any other length or an invalid decorator
    /// combination, and an error from construction when the operands do not form
    /// the instruction.
    #[cfg(feature = "encode")]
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
        let (op, g, _, _) = self.descriptor();
        construct::make(p, op, g, (bits / 8) as u8, options.modifiers()?, ops)
    }
}

pub(crate) fn form(op: u16, g: u8, size: u8) -> Option<Form> {
    use Slot::*;
    let (_, _, name, shape) = AvxConvert::fields(op, g)?.descriptor();
    let half = (size / 2).max(16);
    let slots = match shape {
        Shape::Full => [Reg(size), VSource, Rm(size)],
        Shape::Bias => [Reg(half), VSource, Rm(size)],
        Shape::Narrow => [Reg(half), Rm(size), Empty],
        Shape::Widen => [Reg(size), Rm(half), Empty],
        Shape::Integer => [Reg(size), Rm(size), Empty],
    };
    Some(Form {
        op,
        g,
        size,
        name,
        slots,
        subop: 0,
    })
}
