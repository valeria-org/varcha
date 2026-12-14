//! AVX10 families on existing EVEX maps. Width, W and the prefix group
//! distinguish new encodings from their older VEX and AVX-512 neighbors.
use super::*;
pub(super) mod convert;
pub(super) mod int4;
pub(super) mod interleave;
pub(super) mod matrix;

pub(super) const fn auxiliary1(op: u16, g: u8) -> bool {
    matches!(
        (op, g),
        (0x750 | 0x751, 8 | 10 | 11)
            | (0x7d2 | 0x7d3, 8..=10)
            | (0x767, 9)
            | (0x774, 8 | 10 | 11)
            | (0xe18 | 0xe1b | 0xe74, 0 | 2 | 3)
            | (0xe1e, 3)
    )
}

pub(super) const fn version2(op: u16, g: u8) -> bool {
    auxiliary1(op, g)
        || bf16::contains(op, g)
        || satcvtds::contains(op) && g < 8
        || matches!(
            (op, g),
            (0x32e | 0x32f, 10 | 15)
                | (0x37e, 10)
                | (0x3d6, 9)
                | (0xe6e | 0xe7e, 2)
                | (0xe2e | 0xe2f, 2)
                | (0xe68..=0xe6b, 0 | 1 | 3)
                | (0x752, 8)
                | (0xb42, 10)
                | (0xb52 | 0xb53, 8..=15)
        )
}

pub(super) const fn version3(op: u16, g: u8) -> bool {
    avx10_aux::contains(op, g)
        || int4::contains(op, g)
        || interleave::contains(op, g)
        || matches!(
            (op, g),
            (0x774, 12 | 14 | 15)
                | (0xe18 | 0xe1b | 0xe74, 4 | 6 | 7)
                | (0xe16 | 0xe17, 6 | 7)
                | (0xe1f, 3 | 7)
        )
}

/// AVX10 revision for the selected encoding on the versioned feature path.
/// Some version 2 forms can also be enabled separately with AVX10_1_AUX.
/// The V2_AUX subset of version 3 also has an independent AVX10_2_AUX bit.
/// SM4, MOVRS, BMM, BFLY and APX have additional independent requirements.
pub fn avx10_version(i: &Instruction<'_>) -> Option<u8> {
    if i.profile.target != Target::X86 || i.modifiers & EVEX == 0 {
        return None;
    }
    version(forms::key(i.code), ((i.code >> 10) & 15) as u8)
}

pub(super) fn version(op: u16, g: u8) -> Option<u8> {
    if version3(op, g) {
        Some(3)
    } else if version2(op, g) {
        Some(2)
    } else if matches!((op, g), (0xe6f, _) | (0x7da, 10 | 11)) || matrix::extension(op, g) != 0 {
        Some(1)
    } else {
        None
    }
}

pub(super) fn comparison() -> Effects {
    // AVX10.2 chapter 8, conditional on completing without an unmasked exception.
    Effects {
        reads: 3,
        written: OF | SF | ZF | PF | CF,
        cleared: AF,
        ..Effects::default()
    }
}

/// AVX10.2 zero-extending partial copies (361050-007, chapter 13).
/// Each direction also supports two XMM registers. This keeps both
/// encodings selectable even when the operand lists are identical.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MovZxc {
    /// VMOVD (EVEX F3 0F 7E W0): copy a dword from XMM or memory into an XMM
    /// register, zeroing the rest.
    LoadDword,
    /// VMOVD (EVEX 66 0F D6 W0): copy the low dword of an XMM register to XMM or
    /// memory, zeroing the rest of a register destination.
    StoreDword,
    /// VMOVW (EVEX F3 map 5 6E W0): copy a word from XMM or memory into an XMM
    /// register, zeroing the rest.
    LoadWord,
    /// VMOVW (EVEX F3 map 5 7E W0): copy the low word of an XMM register to XMM or
    /// memory, zeroing the rest of a register destination.
    StoreWord,
}

impl MovZxc {
    /// Identify the copy, or `None` for any other instruction.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        if i.profile.target != Target::X86 || i.modifiers & EVEX == 0 {
            return None;
        }
        Some(match (forms::key(i.code), (i.code >> 10) & 15) {
            (0x37e, 10) => Self::LoadDword,
            (0x3d6, 9) => Self::StoreDword,
            (0xe6e, 2) => Self::LoadWord,
            (0xe7e, 2) => Self::StoreWord,
            _ => return None,
        })
    }

    /// Build the copy in Intel operand order. Loads take an XMM destination and an
    /// XMM or memory source; stores take an XMM or memory destination and an XMM
    /// source. Returns an error when the operands do not fit the direction.
    #[cfg(feature = "encode")]
    pub fn build(
        self,
        p: Profile,
        dst: Operand<'_>,
        src: Operand<'_>,
    ) -> Result<Instruction<'static>> {
        let (op, g) = match self {
            Self::LoadDword => (0x37e, 10),
            Self::StoreDword => (0x3d6, 9),
            Self::LoadWord => (0xe6e, 2),
            Self::StoreWord => (0xe7e, 2),
        };
        construct::make(p, op, g, 16, EVEX, &[dst, src])
    }
}

/// Ordered and unordered scalar comparisons with enhanced EFLAGS.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Comx {
    /// VCOMXSH (EVEX F3 map 5 2F W0): ordered comparison of the low FP16 values.
    Sh,
    /// VCOMXSS (EVEX F3 0F 2F W0): ordered comparison of the low single precision
    /// values.
    Ss,
    /// VCOMXSD (EVEX F2 0F 2F W1): ordered comparison of the low double precision
    /// values.
    Sd,
    /// VUCOMXSH (EVEX F3 map 5 2E W0): unordered comparison of the low FP16 values.
    UnorderedSh,
    /// VUCOMXSS (EVEX F3 0F 2E W0): unordered comparison of the low single
    /// precision values.
    UnorderedSs,
    /// VUCOMXSD (EVEX F2 0F 2E W1): unordered comparison of the low double
    /// precision values.
    UnorderedSd,
}

#[cfg(feature = "encode")]
impl Comx {
    /// Build the comparison of the XMM register `left` with an XMM register or
    /// scalar memory operand `right`. `sae` requests suppress-all-exceptions.
    /// The comparison writes OF, SF, ZF, PF and CF and clears AF.
    pub fn build(
        self,
        p: Profile,
        left: Register,
        right: Operand<'_>,
        sae: bool,
    ) -> Result<Instruction<'static>> {
        let (op, group) = match self {
            Self::Sh => (0xe2f, 2),
            Self::Ss => (0x32f, 10),
            Self::Sd => (0x32f, 15),
            Self::UnorderedSh => (0xe2e, 2),
            Self::UnorderedSs => (0x32e, 10),
            Self::UnorderedSd => (0x32e, 15),
        };
        let mods = EvexOptions {
            rounding: sae.then_some(Rounding::Sae),
            ..Default::default()
        }
        .modifiers()?;
        construct::make(p, op, group, 16, mods, &[left.operand(), right])
    }
}
