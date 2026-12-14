//! AI Compute Extensions. The ISA-level ACE selection is separate
//! from checking the operating system state and active tile palette.
use super::*;
use forms::{Form, Slot};

/// ACE v1 tile operations, including the shared AMX controls and row reads.
pub const ACE1: u64 = 1 << 62;
/// Legacy AMX-AVX512 row reads and row conversions.
pub const AMX_AVX512: u64 = 1 << 63;

/// Operation selected from the encoding. TILEMOVROW reads and writes
/// share one spelling. The destination's register bank selects direction.
/// TOP1PD names the even base of its source pair as operand one.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AceOp {
    Bsrinit,
    Bsrmovf,
    Bsrmovh,
    Bsrmovl,
    Tilemovrow,
    Tilemovcol,
    Tcvtrowd2ps,
    Tcvtrowps2bf16h,
    Tcvtrowps2bf16l,
    Tcvtrowps2phh,
    Tcvtrowps2phl,
    Top2bf16ps,
    Top4bssd,
    Top4bsud,
    Top4busd,
    Top4buud,
    Top4mxbf8ps,
    Top4mxbhf8ps,
    Top4mxhbf8ps,
    Top4mxhf8ps,
    Top4mxbssps,
    Top4mxbsups,
    Top4mxbusps,
    Top4mxbuups,
    Top8fmxbf4ps,
    Top8fmxnssps,
    Top8fmxnsups,
    Top8fmxnusps,
    Top8fmxnuups,
    Top2phps,
    Top1ps,
    Top1pd,
}
use AceOp::*;

impl AceOp {
    pub const fn name(self) -> &'static str {
        match self {
            Bsrinit => "bsrinit",
            Bsrmovf => "bsrmovf",
            Bsrmovh => "bsrmovh",
            Bsrmovl => "bsrmovl",
            Tilemovrow => "tilemovrow",
            Tilemovcol => "tilemovcol",
            Tcvtrowd2ps => "tcvtrowd2ps",
            Tcvtrowps2bf16h => "tcvtrowps2bf16h",
            Tcvtrowps2bf16l => "tcvtrowps2bf16l",
            Tcvtrowps2phh => "tcvtrowps2phh",
            Tcvtrowps2phl => "tcvtrowps2phl",
            Top2bf16ps => "top2bf16ps",
            Top4bssd => "top4bssd",
            Top4bsud => "top4bsud",
            Top4busd => "top4busd",
            Top4buud => "top4buud",
            Top4mxbf8ps => "top4mxbf8ps",
            Top4mxbhf8ps => "top4mxbhf8ps",
            Top4mxhbf8ps => "top4mxhbf8ps",
            Top4mxhf8ps => "top4mxhf8ps",
            Top4mxbssps => "top4mxbssps",
            Top4mxbsups => "top4mxbsups",
            Top4mxbusps => "top4mxbusps",
            Top4mxbuups => "top4mxbuups",
            Top8fmxbf4ps => "top8fmxbf4ps",
            Top8fmxnssps => "top8fmxnssps",
            Top8fmxnsups => "top8fmxnsups",
            Top8fmxnusps => "top8fmxnusps",
            Top8fmxnuups => "top8fmxnuups",
            Top2phps => "top2phps",
            Top1ps => "top1ps",
            Top1pd => "top1pd",
        }
    }

    /// Additional feature in Profile::extensions_2 required alongside
    /// ACE1. The three FP features are independent of each other and ACE_2.
    pub const fn extension_2(self) -> u64 {
        match self {
            Top1ps => ACE_OP_FP32,
            Top1pd => ACE_OP_FP64,
            Top2phps => ACE_OP_FP16,
            Top4mxbsups | Top4mxbusps | Top4mxbuups | Top8fmxbf4ps | Top8fmxnssps
            | Top8fmxnsups | Top8fmxnusps | Top8fmxnuups => ACE_2,
            _ => 0,
        }
    }

    fn scale_mask(self) -> Option<u8> {
        match self {
            Top4mxbf8ps | Top4mxbhf8ps | Top4mxhbf8ps | Top4mxhf8ps | Top4mxbssps | Top4mxbsups
            | Top4mxbusps | Top4mxbuups => Some(0x1b),
            Top8fmxbf4ps | Top8fmxnssps | Top8fmxnsups | Top8fmxnusps | Top8fmxnuups => Some(0x5b),
            _ => None,
        }
    }

    /// Construct a canonical scale immediate, clearing reserved bits.
    #[cfg(feature = "encode")]
    pub fn scale_operand(self, a: u8, b: u8, format: AceScaleFormat) -> Result<Operand<'static>> {
        let mask = self.scale_mask().ok_or(Error::Operand)?;
        if a >= 4 || b >= 4 {
            return Err(Error::Range);
        }
        let fmt = u8::from(format == AceScaleFormat::E5M3) << 6;
        if fmt & !mask != 0 {
            return Err(Error::Operand);
        }
        Ok(Operand::Imm(u64::from(a | b << 3 | fmt)))
    }

    /// Build in Intel operand order. Use Register::BSR0 for explicit
    /// scale-register operands. TOP4MX* and TOP8FMX* take a raw imm8 scale selector.
    #[cfg(feature = "encode")]
    pub fn build(self, p: Profile, ops: &[Operand<'_>]) -> Result<Instruction<'static>> {
        self.build_with_rounding(p, ops, None)
    }

    /// TOP1PS and TOP1PD accept the four EVEX rounding modes, implying
    /// SAE. Plain SAE, masking, broadcast and zeroing are not available.
    #[cfg(feature = "encode")]
    pub fn build_with_rounding(
        self,
        p: Profile,
        ops: &[Operand<'_>],
        rounding: Option<Rounding>,
    ) -> Result<Instruction<'static>> {
        if rounding.is_some()
            && (!matches!(self, Top1ps | Top1pd) || rounding == Some(Rounding::Sae))
        {
            return Err(Error::Operand);
        }
        let load = ops.first() == Some(&Register::BSR0.operand());
        let index = |op, group, imm, ig| {
            if matches!(ops.get(2), Some(Operand::Imm(_) | Operand::Signed(_))) {
                (imm, ig)
            } else {
                (op, group)
            }
        };
        let (op, group) = match self {
            Bsrinit => (INIT, 7),
            Bsrmovf => (BSR, 4),
            Bsrmovh => (BSR, if load { 7 } else { 3 }),
            Bsrmovl => (BSR, if load { 6 } else { 2 }),
            Tilemovrow => {
                let w = if matches!(ops.first(),Some(Operand::Reg(r)) if Register::from_id(*r)?.is_tmm())
                {
                    4
                } else {
                    0
                };
                index(0x74a, 9 | w, 0xb07, 9 | w)
            }
            Tilemovcol => index(0x74b, 13, 0xb2f, 13),
            Tcvtrowd2ps => index(0x74a, 10, 0xb07, 10),
            Tcvtrowps2bf16h => index(0x76d, 11, 0xb07, 11),
            Tcvtrowps2bf16l => index(0x76d, 10, 0xb77, 10),
            Tcvtrowps2phh => index(0x76d, 8, 0xb07, 8),
            Tcvtrowps2phl => index(0x76d, 9, 0xb77, 11),
            Top2bf16ps => (0x75c, 10),
            Top4bssd => (0x75e, 11),
            Top4bsud => (0x75e, 10),
            Top4busd => (0x75e, 9),
            Top4buud => (0x75e, 8),
            Top4mxbf8ps => (0xb8d, 8),
            Top4mxbhf8ps => (0xb8d, 11),
            Top4mxhbf8ps => (0xb8d, 10),
            Top4mxhf8ps => (0xb8d, 9),
            Top4mxbssps => (0xb8f, 11),
            Top4mxbsups => (0xb8f, 10),
            Top4mxbusps => (0xb8f, 9),
            Top4mxbuups => (0xb8f, 8),
            Top8fmxbf4ps => (0xb8c, 10),
            Top8fmxnssps => (0xb8e, 11),
            Top8fmxnsups => (0xb8e, 10),
            Top8fmxnusps => (0xb8e, 9),
            Top8fmxnuups => (0xb8e, 8),
            Top2phps => (0x75c, 11),
            Top1ps => (TOP1, 8),
            Top1pd => (TOP1, 15),
        };
        let (size, mods) = if self == Bsrinit {
            (0, 0)
        } else {
            (
                64,
                EvexOptions {
                    rounding,
                    ..Default::default()
                }
                .modifiers()?,
            )
        };
        construct::make(p, op, group, size, mods, ops)
    }
}

pub(super) const TOP1: u16 = 0x748;
pub(super) const INIT: u16 = 0x749;
pub(super) const BSR: u16 = 0xf95;

pub(super) const fn lookup(op: u16, g: u8) -> Option<AceOp> {
    if op < TOP1 {
        return None;
    }
    Some(match (op, g) {
        (INIT, 7) => Bsrinit,
        (BSR, 4) => Bsrmovf,
        (BSR, 3 | 7) => Bsrmovh,
        (BSR, 2 | 6) => Bsrmovl,
        (0x74a | 0xb07, 9 | 13) => Tilemovrow,
        (0x74b | 0xb2f, 13) => Tilemovcol,
        (0x74a | 0xb07, 10) => Tcvtrowd2ps,
        (0x76d | 0xb07, 11) => Tcvtrowps2bf16h,
        (0x76d | 0xb77, 10) => Tcvtrowps2bf16l,
        (0x76d | 0xb07, 8) => Tcvtrowps2phh,
        (0x76d, 9) | (0xb77, 11) => Tcvtrowps2phl,
        (0x75c, 10) => Top2bf16ps,
        (0x75e, 11) => Top4bssd,
        (0x75e, 10) => Top4bsud,
        (0x75e, 9) => Top4busd,
        (0x75e, 8) => Top4buud,
        (0xb8d, 8) => Top4mxbf8ps,
        (0xb8d, 11) => Top4mxbhf8ps,
        (0xb8d, 10) => Top4mxhbf8ps,
        (0xb8d, 9) => Top4mxhf8ps,
        (0xb8f, 11) => Top4mxbssps,
        (0xb8f, 10) => Top4mxbsups,
        (0xb8f, 9) => Top4mxbusps,
        (0xb8f, 8) => Top4mxbuups,
        (0xb8c, 10) => Top8fmxbf4ps,
        (0xb8e, 11) => Top8fmxnssps,
        (0xb8e, 10) => Top8fmxnsups,
        (0xb8e, 9) => Top8fmxnusps,
        (0xb8e, 8) => Top8fmxnuups,
        (0x75c, 11) => Top2phps,
        (TOP1, 8) => Top1ps,
        (TOP1, 15) => Top1pd,
        _ => return None,
    })
}

/// Includes AMX-AVX512 row reads, even when the profile lacks ACE1.
pub fn ace_op(i: &Instruction<'_>) -> Option<AceOp> {
    if i.profile.target != Target::X86 {
        return None;
    }
    lookup(forms::key(i.code), ((i.code >> 10) & 15) as u8)
}

/// A scale group reads 16 interleaved bytes in its half of BSR0.
/// Half-register updates preserve the other half.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BsrAccess {
    Initialize,
    WriteFull,
    WriteHigh,
    WriteLow,
    ReadHigh,
    ReadLow,
    ReadGroups { a: u8, b: u8 },
}

/// Explicit and implicit BSR0 accesses. ACE consumes `imm8[1:0]` for the
/// upper-half A scales and `imm8[4:3]` for the lower-half B scales.
pub fn bsr_access(i: &Instruction<'_>) -> Option<BsrAccess> {
    let load = i.code & (4 << 10) != 0;
    Some(match ace_op(i)? {
        Bsrinit => BsrAccess::Initialize,
        Bsrmovf => BsrAccess::WriteFull,
        Bsrmovh if load => BsrAccess::WriteHigh,
        Bsrmovl if load => BsrAccess::WriteLow,
        Bsrmovh => BsrAccess::ReadHigh,
        Bsrmovl => BsrAccess::ReadLow,
        _ => {
            let AceScale { a, b, .. } = ace_scale(i)?;
            BsrAccess::ReadGroups { a, b }
        }
    })
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AceScaleFormat {
    E8M0,
    E5M3,
}

/// Two BSR0 group selectors, their interpretation and any reserved
/// bits set in the raw byte. Use AceOp::scale_operand for a new selector.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AceScale {
    pub a: u8,
    pub b: u8,
    pub format: AceScaleFormat,
    pub reserved: u8,
}

/// Bit 6 selects E5M3 only on rank-8 FP4 and INT4 operations (ACE v2 §8.4).
/// XED's UIMM8() and GNU fixtures retain arbitrary reserved bits.
pub fn ace_scale(i: &Instruction<'_>) -> Option<AceScale> {
    let mask = ace_op(i)?.scale_mask()?;
    let raw = match i.operands[3] {
        Operand::Imm(v) => u8::try_from(v).ok()?,
        Operand::Signed(v @ -128..=255) => v as u8,
        _ => return None,
    };
    Some(AceScale {
        a: raw & 3,
        b: (raw >> 3) & 3,
        format: if raw & mask & 0x40 != 0 {
            AceScaleFormat::E5M3
        } else {
            AceScaleFormat::E8M0
        },
        reserved: raw & !mask,
    })
}

fn pair(ops: &[Operand<'_>]) -> Option<[Register; 2]> {
    let Operand::Reg(id) = *ops.get(1)? else {
        return None;
    };
    let r = Register::from_id(id).ok()?;
    let n = r.index();
    if n & 1 != 0 || Register::zmm(n).ok()? != r {
        return None;
    }
    Some([r, Register::zmm(n + 1).ok()?])
}

/// TOP1PD uses a pair of consecutive ZMM registers for the A matrix.
/// The encoded even base supplies rows 0–7. Its successor supplies rows 8–15.
pub fn ace_source_pair(i: &Instruction<'_>) -> Option<[Register; 2]> {
    if ace_op(i)? != Top1pd {
        return None;
    }
    pair(i.operands())
}

/// MXCSR input and possible sticky status updates. MXCSR flags are
/// independent of EFLAGS. See ACE v2 §9.4 and Table 9.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AceMxcsr {
    pub read: u16,
    pub written: u16,
}

pub fn ace_mxcsr(i: &Instruction<'_>) -> Option<AceMxcsr> {
    if !matches!(ace_op(i)?, Top1ps | Top1pd) {
        return None;
    }
    let er = evex::rc(i.modifiers);
    match er {
        // FTZ, RC, PM/UM/OM/DM/IM and DAZ. Zero-divide does not apply.
        0 => Some(AceMxcsr {
            read: 0xfdc0,
            written: 0x3b,
        }),
        // Embedded rounding suppresses exceptions. FTZ and DAZ still apply.
        1..=4 => Some(AceMxcsr {
            read: 0x8040,
            written: 0,
        }),
        _ => None,
    }
}

pub(super) const fn row_index(op: u16) -> bool {
    matches!(op, 0x74a | 0x74b | 0x76d)
}

fn row(op: u16) -> bool {
    row_index(op) || matches!(op, 0xb07 | 0xb2f | 0xb77)
}

pub(super) fn form(kind: AceOp, op: u16, g: u8, size: u8, subop: u8) -> Result<Form> {
    use Slot::*;
    if size != if op == INIT { 0 } else { 64 } || subop != 0 {
        return Err(Error::Operand);
    }
    let bsr = Fixed(Register::BSR0);
    let slots = match kind {
        Bsrinit => [Empty; 3],
        Bsrmovf => [bsr, VSource, Rm(64)],
        Bsrmovh | Bsrmovl if g & 4 != 0 => [bsr, Rm(64), Empty],
        Bsrmovh | Bsrmovl => [Rm(64), bsr, Empty],
        _ if row(op) => {
            let index = if row_index(op) { VSource } else { Empty };
            if g & 4 != 0 {
                [Tile, Rm(64), index]
            } else {
                [Reg(64), RmTile, index]
            }
        }
        _ => [Tile, Rm(64), VSource],
    };
    Ok(Form {
        op,
        g,
        size,
        subop,
        name: kind.name(),
        slots,
    })
}

pub(super) fn shared_row(f: Form) -> bool {
    row(f.op) && f.g & 4 == 0
}

pub(super) fn enabled(kind: AceOp, f: Form, p: Profile) -> bool {
    let extra = kind.extension_2();
    (p.extensions_hi & ACE1 != 0 && p.extensions_2 & extra == extra)
        || shared_row(f) && p.extensions_hi & AMX_AVX512 != 0
}

pub(super) fn invalid_pair(f: Form, ops: &[Operand<'_>]) -> bool {
    f.op == TOP1 && f.g == 15 && pair(ops).is_none()
}

pub(super) fn validate(f: Form, p: Profile, mods: u64) -> Result<()> {
    let mut prefix = if f.op == INIT { 0 } else { EVEX };
    if f.op == TOP1 && (1..=4).contains(&evex::rc(mods)) {
        prefix |= mods & ROUNDING;
    }
    if p.mode != 64 || mods & !(ADDR_OVERRIDE | SEGMENT_MASK) != prefix {
        return Err(Error::Invalid);
    }
    Ok(())
}

pub(super) fn fields(f: Form, mr: u8, r: u8, b: u8) -> Result<()> {
    let valid = match f.op {
        INIT => mr == 0xc0,
        BSR => r == 0 && mr & 0x38 == 0,
        _ if f.slots[0] == Slot::Tile => mr >= 0xc0 && r == 0,
        _ => mr >= 0xc0 && b == 0,
    };
    if valid { Ok(()) } else { Err(Error::Invalid) }
}

pub(super) fn effects(i: &Instruction<'_>, op: u16, g: u8) -> Effects {
    let (reads, writes) = match op {
        INIT => (0, 0),
        BSR if g == 4 => (6, 1),
        BSR => (2, 1),
        _ if row(op) && g & 4 == 0 => (6, 1),
        _ => ((1u8 << i.operands().len()) - 1, 1),
    };
    Effects {
        reads,
        writes,
        ..Default::default()
    }
}
