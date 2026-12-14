//! AVX10_V2_AUX, enumerated independently from full AVX10 revisions.
//! See the ACE v1 specification §§6.2 and 9.
use super::*;
use forms::{Form, Slot};

/// The optional vector conversion and byte operations in ACE v1.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Avx10Aux {
    /// VCVTBF42HF8 (EVEX NP map 5 37 W0): widen BF4 from a half-length source to
    /// HF8.
    Cvtbf42hf8,
    /// VCVTBF62HF8 (EVEX 66 map 5 37 W1): convert BF6 to HF8. Registers only.
    Cvtbf62hf8,
    /// VCVTBF82BF4S (EVEX F3 map 5 3D W1): narrow BF8 to BF4 with saturation into a
    /// half-length destination. No writemask.
    Cvtbf82bf4s,
    /// VCVTBF82BF6S (EVEX F3 map 5 3E W1): convert BF8 to BF6 with saturation.
    /// Registers only, no writemask.
    Cvtbf82bf6s,
    /// VCVTBF82PS (EVEX NP map 5 36 W1): widen BF8 from a quarter-length source to
    /// single precision.
    Cvtbf82ps,
    /// VCVTBIASPS2BF8 (EVEX NP map 5 39 W0): convert single precision to BF8 with a
    /// per-element rounding bias.
    Cvtbiasps2bf8,
    /// VCVTBIASPS2BF8S (EVEX NP map 5 3B W0): VCVTBIASPS2BF8 with saturation.
    Cvtbiasps2bf8s,
    /// VCVTBIASPS2HF8 (EVEX NP map 5 38 W0): convert single precision to HF8 with a
    /// per-element rounding bias.
    Cvtbiasps2hf8,
    /// VCVTBIASPS2HF8S (EVEX NP map 5 3A W0): VCVTBIASPS2HF8 with saturation.
    Cvtbiasps2hf8s,
    /// VCVTHF62HF8 (EVEX 66 map 5 37 W0): convert HF6 to HF8. Registers only.
    Cvthf62hf8,
    /// VCVTHF82BF4S (EVEX F3 map 5 3D W0): narrow HF8 to BF4 with saturation into a
    /// half-length destination. No writemask.
    Cvthf82bf4s,
    /// VCVTHF82HF6S (EVEX F3 map 5 3C W0): convert HF8 to HF6 with saturation.
    /// Registers only, no writemask.
    Cvthf82hf6s,
    /// VCVTHF82PS (EVEX NP map 5 36 W0): widen HF8 from a quarter-length source to
    /// single precision.
    Cvthf82ps,
    /// VCVTPS2BF8 (EVEX F3 map 5 39 W0): convert single precision to BF8 in an XMM
    /// destination.
    Cvtps2bf8,
    /// VCVTPS2BF8S (EVEX F3 map 5 3B W0): VCVTPS2BF8 with saturation.
    Cvtps2bf8s,
    /// VCVTPS2HF8 (EVEX F3 map 5 38 W0): convert single precision to HF8 in an XMM
    /// destination.
    Cvtps2hf8,
    /// VCVTPS2HF8S (EVEX F3 map 5 3A W0): VCVTPS2HF8 with saturation.
    Cvtps2hf8s,
    /// VCVTROPS2HF8 (EVEX 66 map 5 38 W0): convert single precision to HF8,
    /// rounding to odd.
    Cvtrops2hf8,
    /// VCVTROPS2HF8S (EVEX 66 map 5 3A W0): VCVTROPS2HF8 with saturation.
    Cvtrops2hf8s,
    /// VPMOVSSDB (EVEX F3 0F38 41 W0): narrow dwords to bytes in an XMM register or
    /// quarter-length memory destination. A masked store cannot zero.
    Pmovssdb,
    /// VUNPACKB (EVEX NP 0F3A 3D W0): rearrange bytes of a full-width source under
    /// the control of an immediate byte. Every immediate value is accepted.
    Unpackb,
}

impl Avx10Aux {
    /// Instruction selectors, independent of vector width and addressing.
    pub const ALL: [Self; 21] = [
        Self::Cvtbf42hf8,
        Self::Cvtbf62hf8,
        Self::Cvtbf82bf4s,
        Self::Cvtbf82bf6s,
        Self::Cvtbf82ps,
        Self::Cvtbiasps2bf8,
        Self::Cvtbiasps2bf8s,
        Self::Cvtbiasps2hf8,
        Self::Cvtbiasps2hf8s,
        Self::Cvthf62hf8,
        Self::Cvthf82bf4s,
        Self::Cvthf82hf6s,
        Self::Cvthf82ps,
        Self::Cvtps2bf8,
        Self::Cvtps2bf8s,
        Self::Cvtps2hf8,
        Self::Cvtps2hf8s,
        Self::Cvtrops2hf8,
        Self::Cvtrops2hf8s,
        Self::Pmovssdb,
        Self::Unpackb,
    ];

    // Map 5 groups are W:pp. Maps 2 and 3 set group bit 3 for EVEX.
    fn recipe(self) -> (u16, u8, &'static str) {
        use Avx10Aux::*;
        match self {
            Cvthf82ps => (0xe36, 0, "vcvthf82ps"),
            Cvtbf82ps => (0xe36, 4, "vcvtbf82ps"),
            Cvtbf42hf8 => (0xe37, 0, "vcvtbf42hf8"),
            Cvthf62hf8 => (0xe37, 1, "vcvthf62hf8"),
            Cvtbf62hf8 => (0xe37, 5, "vcvtbf62hf8"),
            Cvtbiasps2hf8 => (0xe38, 0, "vcvtbiasps2hf8"),
            Cvtbiasps2bf8 => (0xe39, 0, "vcvtbiasps2bf8"),
            Cvtbiasps2hf8s => (0xe3a, 0, "vcvtbiasps2hf8s"),
            Cvtbiasps2bf8s => (0xe3b, 0, "vcvtbiasps2bf8s"),
            Cvtrops2hf8 => (0xe38, 1, "vcvtrops2hf8"),
            Cvtrops2hf8s => (0xe3a, 1, "vcvtrops2hf8s"),
            Cvtps2hf8 => (0xe38, 2, "vcvtps2hf8"),
            Cvtps2bf8 => (0xe39, 2, "vcvtps2bf8"),
            Cvtps2hf8s => (0xe3a, 2, "vcvtps2hf8s"),
            Cvtps2bf8s => (0xe3b, 2, "vcvtps2bf8s"),
            Cvthf82hf6s => (0xe3c, 2, "vcvthf82hf6s"),
            Cvthf82bf4s => (0xe3d, 2, "vcvthf82bf4s"),
            Cvtbf82bf4s => (0xe3d, 6, "vcvtbf82bf4s"),
            Cvtbf82bf6s => (0xe3e, 6, "vcvtbf82bf6s"),
            Pmovssdb => (0x741, 10, "vpmovssdb"),
            Unpackb => (0xb3d, 8, "vunpackb"),
        }
    }

    fn lookup(op: u16, g: u8) -> Option<Self> {
        use Avx10Aux::*;
        Some(match (op, g) {
            (0xe36, 0) => Cvthf82ps,
            (0xe36, 4) => Cvtbf82ps,
            (0xe37, 0) => Cvtbf42hf8,
            (0xe37, 1) => Cvthf62hf8,
            (0xe37, 5) => Cvtbf62hf8,
            (0xe38, 0) => Cvtbiasps2hf8,
            (0xe39, 0) => Cvtbiasps2bf8,
            (0xe3a, 0) => Cvtbiasps2hf8s,
            (0xe3b, 0) => Cvtbiasps2bf8s,
            (0xe38, 1) => Cvtrops2hf8,
            (0xe3a, 1) => Cvtrops2hf8s,
            (0xe38, 2) => Cvtps2hf8,
            (0xe39, 2) => Cvtps2bf8,
            (0xe3a, 2) => Cvtps2hf8s,
            (0xe3b, 2) => Cvtps2bf8s,
            (0xe3c, 2) => Cvthf82hf6s,
            (0xe3d, 2) => Cvthf82bf4s,
            (0xe3d, 6) => Cvtbf82bf4s,
            (0xe3e, 6) => Cvtbf82bf6s,
            (0x741, 10) => Pmovssdb,
            (0xb3d, 8) => Unpackb,
            _ => return None,
        })
    }

    /// Identify an AUX encoding, including one unavailable on the selected profile.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        if i.profile.target != Target::X86 || i.modifiers & EVEX == 0 {
            return None;
        }
        Self::lookup(forms::key(i.code), ((i.code >> 10) & 15) as u8)
    }

    /// Canonical lowercase spelling including the leading v.
    pub fn mnemonic(self) -> &'static str {
        self.recipe().2
    }

    /// Look up a canonical vector mnemonic, ignoring ASCII case.
    pub fn named(text: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|k| k.mnemonic().eq_ignore_ascii_case(text))
    }

    /// Build in Intel operand order. The width is the encoded vector length
    /// (128, 256 or 512 bits), including when one side only uses part of XMM.
    /// VUNPACKB takes an explicit final byte immediate.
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
        let (op, g, _) = self.recipe();
        construct::make(p, op, g, (bits / 8) as u8, options.modifiers()?, ops)
    }
}

/// Map 5 has a dedicated opcode range. 0F38 and 0F3A share slots with
/// other prefix groups, including the VEX VPHMINPOSUW encoding.
pub(super) const fn contains(op: u16, g: u8) -> bool {
    matches!((op, g), (0xe36..=0xe3e, _) | (0x741, 10) | (0xb3d, 8))
}

pub(super) fn form(op: u16, g: u8, size: u8) -> Result<Form> {
    use Slot::*;
    if !matches!(size, 16 | 32 | 64) {
        return Err(Error::Operand);
    }
    let kind = Avx10Aux::lookup(op, g).ok_or(Error::Invalid)?;
    let half = (size / 2).max(16);
    let slots = match (op, g) {
        (0xe36, _) => [Reg(size), Rm(16), Empty],
        (0xe37, 0) => [Reg(size), Rm(half), Empty],
        (0xe38..=0xe3b, 0) => [Reg(16), VSource, Rm(size)],
        (0xe38..=0xe3b, _) => [Reg(16), Rm(size), Empty],
        (0xe3c | 0xe3e, _) => [Rm(size), Reg(size), Empty],
        (0xe3d, _) => [Rm(half), Reg(size), Empty],
        (0x741, _) => [Rm(16), Reg(size), Empty],
        // The map 3A tail helper supplies VUNPACKB's immediate.
        _ => [Reg(size), Rm(size), Empty],
    };
    Ok(Form {
        op,
        g,
        size,
        subop: 0,
        name: kind.mnemonic(),
        slots,
    })
}

// In bytes, also the compressed displacement multiplier. The 6-bit
// conversions use whole registers and do not have a memory form.
pub(super) fn memory_size(f: Form, mods: u64) -> u8 {
    match f.op {
        0xe36 | 0x741 => f.size / 4,
        0xe37 | 0xe3d => f.size / 2,
        _ if mods & BROADCAST != 0 => 4,
        _ => f.size,
    }
}

pub(super) fn validate(f: Form, mods: u64) -> Result<()> {
    if mods & EVEX == 0
        || mods & !(EVEX | MASK | ZEROING | BROADCAST | ADDR_OVERRIDE | SEGMENT_MASK) != 0
        || mods & ZEROING != 0 && mods & MASK == 0
        || mods & MASK != 0 && matches!(f.op, 0xe3c..=0xe3e)
        || mods & BROADCAST != 0 && !matches!(f.op, 0xe38..=0xe3b)
    {
        return Err(Error::Invalid);
    }
    Ok(())
}

pub(super) fn check_memory(f: Form, ops: &[Operand<'_>], mods: u64) -> Result<()> {
    if (matches!(f.op, 0xe3c | 0xe3e) || f.op == 0xe37 && f.g != 0)
        && ops.iter().any(|o| matches!(o, Operand::Mem(_)))
    {
        return Err(Error::Invalid);
    }
    evex::check_memory(ops, mods)
}
