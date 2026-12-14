//! AVX10.3 map 5 conversions to packed FP4 and 4-bit integers.
//! W selects FP16/BF16 inputs. The prefix selects one source, a pair
//! of sources, or a full-width bias vector followed by one source.
use super::*;
use forms::{Form, Slot};

/// The width passed to `build` is the input width. Single-source and
/// biased conversions write XMM. A pair of ZMM inputs writes YMM.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Int4Convert {
    /// VCVTPH2UNS (EVEX F3 map 5 75 W0): convert FP16 to unsigned 4-bit integers.
    Cvtph2uns,
    /// VCVTPH2BF4S (EVEX F3 map 5 76 W0): convert FP16 to BF4 with saturation.
    Cvtph2bf4s,
    /// VCVTPH2SNS (EVEX F3 map 5 77 W0): convert FP16 to signed 4-bit integers.
    Cvtph2sns,
    /// VCVTBF162UNS (EVEX F3 map 5 75 W1): convert BF16 to unsigned 4-bit integers.
    Cvtbf162uns,
    /// VCVTBF162BF4S (EVEX F3 map 5 76 W1): convert BF16 to BF4 with saturation.
    Cvtbf162bf4s,
    /// VCVTBF162SNS (EVEX F3 map 5 77 W1): convert BF16 to signed 4-bit integers.
    Cvtbf162sns,
    /// VCVT2PH2UNS (EVEX F2 map 5 75 W0): convert two FP16 sources to unsigned
    /// 4-bit integers packed into one destination.
    Cvt2ph2uns,
    /// VCVT2PH2BF4S (EVEX F2 map 5 76 W0): convert two FP16 sources to BF4 with
    /// saturation, packed into one destination.
    Cvt2ph2bf4s,
    /// VCVT2PH2SNS (EVEX F2 map 5 77 W0): convert two FP16 sources to signed 4-bit
    /// integers packed into one destination.
    Cvt2ph2sns,
    /// VCVT2BF162UNS (EVEX F2 map 5 75 W1): convert two BF16 sources to unsigned
    /// 4-bit integers packed into one destination.
    Cvt2bf162uns,
    /// VCVT2BF162BF4S (EVEX F2 map 5 76 W1): convert two BF16 sources to BF4 with
    /// saturation, packed into one destination.
    Cvt2bf162bf4s,
    /// VCVT2BF162SNS (EVEX F2 map 5 77 W1): convert two BF16 sources to signed 4-bit
    /// integers packed into one destination.
    Cvt2bf162sns,
    /// VCVTBIASPH2BF4S (EVEX NP map 5 76 W0): convert FP16 to BF4 with saturation
    /// and a per-element rounding bias from the full-width bias vector.
    Cvtbiasph2bf4s,
    /// VCVTBIASBF162BF4S (EVEX NP map 5 76 W1): convert BF16 to BF4 with saturation
    /// and a per-element rounding bias from the full-width bias vector.
    Cvtbiasbf162bf4s,
}

impl Int4Convert {
    /// Identify the selected conversion independently of feature availability.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        if i.profile.target != Target::X86 || i.modifiers & EVEX == 0 {
            return None;
        }
        Self::fields(forms::key(i.code), ((i.code >> 10) & 15) as u8)
    }

    const fn fields(op: u16, g: u8) -> Option<Self> {
        use Int4Convert::*;
        Some(match (op, g) {
            (0xe75, 2) => Cvtph2uns,
            (0xe76, 2) => Cvtph2bf4s,
            (0xe77, 2) => Cvtph2sns,
            (0xe75, 6) => Cvtbf162uns,
            (0xe76, 6) => Cvtbf162bf4s,
            (0xe77, 6) => Cvtbf162sns,
            (0xe75, 3) => Cvt2ph2uns,
            (0xe76, 3) => Cvt2ph2bf4s,
            (0xe77, 3) => Cvt2ph2sns,
            (0xe75, 7) => Cvt2bf162uns,
            (0xe76, 7) => Cvt2bf162bf4s,
            (0xe77, 7) => Cvt2bf162sns,
            (0xe76, 0) => Cvtbiasph2bf4s,
            (0xe76, 4) => Cvtbiasbf162bf4s,
            _ => return None,
        })
    }

    fn descriptor(self) -> (u16, u8, &'static str) {
        use Int4Convert::*;
        match self {
            Cvtph2uns => (0xe75, 2, "vcvtph2uns"),
            Cvtph2bf4s => (0xe76, 2, "vcvtph2bf4s"),
            Cvtph2sns => (0xe77, 2, "vcvtph2sns"),
            Cvtbf162uns => (0xe75, 6, "vcvtbf162uns"),
            Cvtbf162bf4s => (0xe76, 6, "vcvtbf162bf4s"),
            Cvtbf162sns => (0xe77, 6, "vcvtbf162sns"),
            Cvt2ph2uns => (0xe75, 3, "vcvt2ph2uns"),
            Cvt2ph2bf4s => (0xe76, 3, "vcvt2ph2bf4s"),
            Cvt2ph2sns => (0xe77, 3, "vcvt2ph2sns"),
            Cvt2bf162uns => (0xe75, 7, "vcvt2bf162uns"),
            Cvt2bf162bf4s => (0xe76, 7, "vcvt2bf162bf4s"),
            Cvt2bf162sns => (0xe77, 7, "vcvt2bf162sns"),
            Cvtbiasph2bf4s => (0xe76, 0, "vcvtbiasph2bf4s"),
            Cvtbiasbf162bf4s => (0xe76, 4, "vcvtbiasbf162bf4s"),
        }
    }

    /// Pass Intel-order operands. Only the memory broadcast decorator is legal.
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
        let (op, g, _) = self.descriptor();
        construct::make(p, op, g, (bits / 8) as u8, options.modifiers()?, ops)
    }
}

pub(crate) const fn contains(op: u16, g: u8) -> bool {
    Int4Convert::fields(op, g).is_some()
}

pub(crate) fn form(op: u16, g: u8, size: u8) -> Option<Form> {
    use Slot::*;
    let (_, _, name) = Int4Convert::fields(op, g)?.descriptor();
    let slots = match g & 3 {
        2 => [Reg(16), Rm(size), Empty],
        3 => [Reg((size / 2).max(16)), VSource, Rm(size)],
        _ => [Reg(16), VSource, Rm(size)], // bias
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
