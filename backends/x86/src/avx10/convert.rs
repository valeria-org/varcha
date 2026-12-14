//! FP8 packing, half conversion and saturating integer conversions.
use super::*;
use forms::{Form, Slot};

/// The width passed to `AvxConvert::build` is the encoded vector length.
/// Bias inputs and both packed sources use the full length. Narrow FP8
/// destinations use at least an XMM register even for eight output bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AvxConvert {
    Cvt2ph2bf8,
    Cvt2ph2bf8s,
    Cvt2ph2hf8,
    Cvt2ph2hf8s,
    Cvtbiasph2bf8,
    Cvtbiasph2bf8s,
    Cvtbiasph2hf8,
    Cvtbiasph2hf8s,
    Cvtph2bf8,
    Cvtph2bf8s,
    Cvtph2hf8,
    Cvtph2hf8s,
    Cvthf82ph,
    Cvt2ps2phx,
    Cvtbf162ibs,
    Cvtbf162iubs,
    Cvttbf162ibs,
    Cvttbf162iubs,
    Cvtph2ibs,
    Cvtph2iubs,
    Cvttph2ibs,
    Cvttph2iubs,
    Cvtps2ibs,
    Cvtps2iubs,
    Cvttps2ibs,
    Cvttps2iubs,
    Cvt2bf162bf8,
    Cvt2bf162bf8s,
    Cvt2bf162hf8,
    Cvt2bf162hf8s,
    Cvt2bf162uf8,
    Cvt2bf162uf8s,
    Cvtbiasbf162bf8,
    Cvtbiasbf162bf8s,
    Cvtbiasbf162hf8,
    Cvtbiasbf162hf8s,
    Cvtbf162bf8,
    Cvtbf162bf8s,
    Cvtbf162hf8,
    Cvtbf162hf8s,
    Cvtbf162uf8,
    Cvtbf162uf8s,
    Cvtbf82bf16,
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
