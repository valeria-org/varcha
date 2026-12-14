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
    Ps2Dqs,
    Ps2Udqs,
    Ps2Qqs,
    Ps2Uqqs,
    Pd2Dqs,
    Pd2Udqs,
    Pd2Qqs,
    Pd2Uqqs,
    Ss2Sis,
    Ss2Usis,
    Sd2Sis,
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
