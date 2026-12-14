//! AVX10.3 packed byte/word interleave across the entire vector length.
use super::*;
use forms::{Form, Slot};

/// Select which half of the two source vectors supplies the interleaved
/// elements. A memory source still uses a full-length tuple in every form.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AvxInterleave {
    /// VPINTERLEAVELB (EVEX 66 map 6 60 W0): interleave the bytes of the low halves
    /// of both sources.
    LowBytes,
    /// VPINTERLEAVELW (EVEX 66 map 6 61 W0): interleave the words of the low halves
    /// of both sources.
    LowWords,
    /// VPINTERLEAVEHB (EVEX 66 map 6 68 W0): interleave the bytes of the high halves
    /// of both sources.
    HighBytes,
    /// VPINTERLEAVEHW (EVEX 66 map 6 69 W0): interleave the words of the high halves
    /// of both sources.
    HighWords,
}

impl AvxInterleave {
    /// Identify an interleave even when its feature is disabled.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        if i.profile.target != Target::X86 || i.modifiers & EVEX == 0 {
            return None;
        }
        Self::fields(forms::key(i.code), ((i.code >> 10) & 15) as u8)
    }

    const fn fields(op: u16, g: u8) -> Option<Self> {
        Some(match (op, g) {
            (0xf60, 1) => Self::LowBytes,
            (0xf61, 1) => Self::LowWords,
            (0xf68, 1) => Self::HighBytes,
            (0xf69, 1) => Self::HighWords,
            _ => return None,
        })
    }

    fn descriptor(self) -> (u16, &'static str) {
        match self {
            Self::LowBytes => (0xf60, "vpinterleavelb"),
            Self::LowWords => (0xf61, "vpinterleavelw"),
            Self::HighBytes => (0xf68, "vpinterleavehb"),
            Self::HighWords => (0xf69, "vpinterleavehw"),
        }
    }

    /// Build in Intel operand order. The three vector operands must match
    /// the specified width. Only the last source may be memory.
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
        construct::make(
            p,
            self.descriptor().0,
            1,
            (bits / 8) as u8,
            options.modifiers()?,
            ops,
        )
    }
}

pub(crate) const fn contains(op: u16, g: u8) -> bool {
    AvxInterleave::fields(op, g).is_some()
}

pub(crate) fn form(op: u16, g: u8, size: u8) -> Option<Form> {
    use Slot::*;
    let (_, name) = AvxInterleave::fields(op, g)?.descriptor();
    Some(Form {
        op,
        g,
        size,
        name,
        subop: 0,
        slots: [Reg(size), VSource, Rm(size)],
    })
}
