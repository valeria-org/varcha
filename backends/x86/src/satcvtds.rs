//! AVX10.2 truncating conversions with saturation, EVEX map 5 6C/6D.
//! For packed forms W selects the input element and pp the output.
//! For scalar forms pp selects the input and W the GPR width.
use super::*;
use forms::{Form, Slot};

pub(super) const fn contains(op: u16) -> bool {
    matches!(op, 0xe6c | 0xe6d)
}

pub(super) fn scalar(op: u16, g: u8) -> bool {
    contains(op) && g & 2 != 0
}

pub(super) fn form(op: u16, g: u8, size: u8) -> Result<Form> {
    use Slot::*;
    let name = match (op, g) {
        (0xe6c, 0) => "vcvttps2udqs",
        (0xe6c, 1) => "vcvttps2uqqs",
        (0xe6c, 4) => "vcvttpd2udqs",
        (0xe6c, 5) => "vcvttpd2uqqs",
        (0xe6c, 2 | 6) => "vcvttss2usis",
        (0xe6c, 3 | 7) => "vcvttsd2usis",
        (0xe6d, 0) => "vcvttps2dqs",
        (0xe6d, 1) => "vcvttps2qqs",
        (0xe6d, 4) => "vcvttpd2dqs",
        (0xe6d, 5) => "vcvttpd2qqs",
        (0xe6d, 2 | 6) => "vcvttss2sis",
        (0xe6d, 3 | 7) => "vcvttsd2sis",
        _ => return Err(Error::Unsupported),
    };
    let short = (size / 2).max(16);
    let (dst, src) = match g {
        0 | 5 => (size, size),
        1 => (size, short),
        4 => (short, size),
        2 | 3 => (4, 16),
        _ => (8, 16),
    };
    Ok(Form {
        op,
        g,
        size,
        name,
        slots: [Reg(dst), Rm(src), Empty],
        subop: 0,
    })
}

pub(super) fn widening(g: u8) -> u8 {
    if g == 1 { 2 } else { 1 }
}

pub(super) fn memory_size(f: Form, mods: u64) -> u8 {
    if scalar(f.op, f.g) {
        if f.g & 1 == 0 { 4 } else { 8 }
    } else if mods & BROADCAST != 0 {
        if f.g & 4 == 0 { 4 } else { 8 }
    } else {
        f.size / widening(f.g)
    }
}

/// AVX10.2 saturating truncation from single or double precision to signed
/// or unsigned dwords, qwords or scalar integers.
#[cfg(feature = "encode")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SatCvtDs {
    /// VCVTTPS2DQS (EVEX.NP.MAP5.W0 6D): single precision to signed dwords.
    Ps2Dqs,
    /// VCVTTPS2UDQS (EVEX.NP.MAP5.W0 6C): single precision to unsigned dwords.
    Ps2Udqs,
    /// VCVTTPS2QQS (EVEX.66.MAP5.W0 6D): single precision to signed qwords, from a
    /// source half the destination's width.
    Ps2Qqs,
    /// VCVTTPS2UQQS (EVEX.66.MAP5.W0 6C): single precision to unsigned qwords, from a
    /// source half the destination's width.
    Ps2Uqqs,
    /// VCVTTPD2DQS (EVEX.NP.MAP5.W1 6D): double precision to signed dwords, into a
    /// destination half the source's width.
    Pd2Dqs,
    /// VCVTTPD2UDQS (EVEX.NP.MAP5.W1 6C): double precision to unsigned dwords, into a
    /// destination half the source's width.
    Pd2Udqs,
    /// VCVTTPD2QQS (EVEX.66.MAP5.W1 6D): double precision to signed qwords.
    Pd2Qqs,
    /// VCVTTPD2UQQS (EVEX.66.MAP5.W1 6C): double precision to unsigned qwords.
    Pd2Uqqs,
    /// VCVTTSS2SIS (EVEX.F3.MAP5 6D): the low single-precision value to a signed
    /// 32- or 64-bit general register; W1 for 64 bits.
    Ss2Sis,
    /// VCVTTSS2USIS (EVEX.F3.MAP5 6C): the low single-precision value to an unsigned
    /// 32- or 64-bit general register; W1 for 64 bits.
    Ss2Usis,
    /// VCVTTSD2SIS (EVEX.F2.MAP5 6D): the low double-precision value to a signed
    /// 32- or 64-bit general register; W1 for 64 bits.
    Sd2Sis,
    /// VCVTTSD2USIS (EVEX.F2.MAP5 6C): the low double-precision value to an unsigned
    /// 32- or 64-bit general register; W1 for 64 bits.
    Sd2Usis,
}

#[cfg(feature = "encode")]
impl SatCvtDs {
    /// Width in bits is the wider vector width for packed conversions,
    /// or 128 for a scalar conversion. The destination selects GPR width.
    /// Only scalar and 512-bit register sources support SAE.
    pub fn build(
        self,
        p: Profile,
        bits: u16,
        dst: Register,
        src: Operand<'_>,
        options: EvexOptions,
    ) -> Result<Instruction<'static>> {
        if !matches!(bits, 128 | 256 | 512) {
            return Err(Error::Operand);
        }
        let wide = if dst.bits() == 64 { 4 } else { 0 };
        let (op, group) = match self {
            Self::Ps2Dqs => (0xe6d, 0),
            Self::Ps2Udqs => (0xe6c, 0),
            Self::Ps2Qqs => (0xe6d, 1),
            Self::Ps2Uqqs => (0xe6c, 1),
            Self::Pd2Dqs => (0xe6d, 4),
            Self::Pd2Udqs => (0xe6c, 4),
            Self::Pd2Qqs => (0xe6d, 5),
            Self::Pd2Uqqs => (0xe6c, 5),
            Self::Ss2Sis => (0xe6d, 2 | wide),
            Self::Ss2Usis => (0xe6c, 2 | wide),
            Self::Sd2Sis => (0xe6d, 3 | wide),
            Self::Sd2Usis => (0xe6c, 3 | wide),
        };
        construct::make(
            p,
            op,
            group,
            (bits / 8) as u8,
            options.modifiers()?,
            &[dst.operand(), src],
        )
    }
}
