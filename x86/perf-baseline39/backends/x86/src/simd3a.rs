//! Construction of map 0F3A. Reuse common vector selectors and the same
//! prefix, width, slot, register and tuple checks as decode and editing.
use super::*;

/// Operations with the trailing byte on map 0F3A. The encoding selects a
/// legacy or V-prefixed mnemonic only where both have the same meaning.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Simd3a {
    Permq,
    Permpd,
    Pblendd,
    Alignd,
    Alignq,
    Permilps,
    Permilpd,
    Perm2f128,
    Round(FloatShape),
    Rndscale(FloatShape),
    Rndscaleph,
    Rndscalesh,
    Blendps,
    Blendpd,
    Pblendw,
    Palignr,
    Pextrb,
    Pextrw,
    Pextrd,
    Pextrq,
    Extractps,
    Insertf128,
    Extractf128,
    Insertf32x4,
    Insertf64x2,
    Insertf32x8,
    Insertf64x4,
    Extractf32x4,
    Extractf64x2,
    Extractf32x8,
    Extractf64x4,
    Cvtps2ph,
    Pcmpud,
    Pcmpuq,
    Pcmpd,
    Pcmpq,
    Pinsrb,
    Insertps,
    Pinsrd,
    Pinsrq,
    Shuff32x4,
    Shuff64x2,
    Pternlogd,
    Pternlogq,
    Getmant(FloatShape),
    Getmantph,
    Getmantsh,
    Kshiftr,
    Kshiftl,
    Inserti128,
    Extracti128,
    Inserti32x4,
    Inserti64x2,
    Inserti32x8,
    Inserti64x4,
    Extracti32x4,
    Extracti64x2,
    Extracti32x8,
    Extracti64x4,
    Pcmpub,
    Pcmpuw,
    Pcmpb,
    Pcmpw,
    Dpps,
    Dppd,
    Mpsadbw,
    Dbpsadbw,
    Shufi32x4,
    Shufi64x2,
    Pclmulqdq,
    Perm2i128,
    Permil2ps,
    Permil2pd,
    Blendvps,
    Blendvpd,
    Pblendvb,
    Range(FloatShape),
    Minmax(FloatShape),
    Minmaxph,
    Minmaxsh,
    Minmaxbf16,
    Fixupimm(FloatShape),
    Reduce(FloatShape),
    Reduceph,
    Reducesh,
    Fma4(FmaOp, FloatShape),
    Pcmpestrm,
    Pcmpestrm64,
    Pcmpestri,
    Pcmpestri64,
    Pcmpistrm,
    Pcmpistri,
    Fpclass(FloatShape),
    Fpclassph,
    Fpclasssh,
    Pshldw,
    Pshldd,
    Pshldq,
    Pshrdw,
    Pshrdd,
    Pshrdq,
    Cmpph,
    Cmpsh,
    Sha1rnds4,
    Gf2p8affineqb,
    Gf2p8affineinvqb,
    Sm3rnds2,
    Aeskeygenassist,
    Hreset,
    Rorx,
}

// Low bit selects double precision. Bit 1 selects the scalar operation.
fn shape(s: FloatShape) -> u8 {
    match s {
        FloatShape::Ps => 0,
        FloatShape::Pd => 1,
        FloatShape::Ss => 2,
        FloatShape::Sd => 3,
    }
}

fn fma4(op: FmaOp, s: FloatShape) -> Result<u8> {
    let base = match op {
        FmaOp::AddSub => 0x5c,
        FmaOp::SubAdd => 0x5e,
        FmaOp::Add => 0x68,
        FmaOp::Sub => 0x6c,
        FmaOp::NegAdd => 0x78,
        FmaOp::NegSub => 0x7c,
    };
    if base < 0x68 && matches!(s, FloatShape::Ss | FloatShape::Sd) {
        return Err(Error::Operand);
    }
    Ok(base + shape(s))
}

impl Simd3a {
    /// Build in Intel operand order. The width in bits denotes the wide side
    /// of vector conversions, insertions and extractions, or the operand size
    /// for MMX PALIGNR (64), KSHIFT (8/16/32/64), RORX (32/64) and HRESET (8).
    /// FMA4 and VPERMIL2 select the register-control byte's operand position
    /// from the memory source. Use from_code to retain a non-default register
    /// order for all-register inputs.
    pub fn build(
        self,
        p: Profile,
        encoding: VectorEncoding,
        bits: u16,
        ops: &[Operand<'_>],
    ) -> Result<Instruction<'static>> {
        use Simd3a::*;
        let (map, ev, mods) = match encoding {
            VectorEncoding::Legacy => (map3a::SSE, false, 0),
            VectorEncoding::Vex => (map3a::VEX, false, 0),
            VectorEncoding::Evex(opt) => (map3a::VEX, true, opt.modifiers()?),
        };
        let legacy = map == map3a::SSE;
        let vex = !legacy && !ev;
        if !matches!(bits, 8 | 16 | 32 | 64 | 128 | 256 | 512) {
            return Err(Error::Operand);
        }
        let r64 = |n: usize| matches!(ops.get(n), Some(&Operand::Reg(id)) if Register::from_id(id).is_ok_and(|r| r.bits() == 64));
        let by_shape = |base, s| (base + (shape(s) >> 1), shape(s) & 1 != 0, 1);
        let (b, w, pp): (u8, bool, u8) = match self {
            Permq | Permpd => (u8::from(self == Permpd), true, 1),
            Pblendd => (2, false, 1),
            Alignd | Alignq => (3, self == Alignq, 1),
            Permilps | Permilpd => (
                if self == Permilpd { 5 } else { 4 },
                ev && self == Permilpd,
                1,
            ),
            Perm2f128 => (6, false, 1),
            Round(s) if !ev => (8 + shape(s), false, 1),
            Rndscale(s) if ev => (8 + shape(s), shape(s) & 1 != 0, 1),
            Rndscaleph => (8, false, 0),
            Rndscalesh => (10, false, 0),
            Blendps => (12, false, 1),
            Blendpd => (13, false, 1),
            Pblendw => (14, false, 1),
            Palignr => (15, false, u8::from(bits != 64)),
            Pextrb => (0x14, r64(0), 1),
            Pextrw => (0x15, r64(0), 1),
            Pextrd | Pextrq => (0x16, self == Pextrq, 1),
            Extractps => (0x17, r64(0), 1),
            Insertf128 | Extractf128 if vex => (0x18 + u8::from(self == Extractf128), false, 1),
            Insertf32x4 | Insertf64x2 if ev => (0x18, self == Insertf64x2, 1),
            Extractf32x4 | Extractf64x2 if ev => (0x19, self == Extractf64x2, 1),
            Insertf32x8 | Insertf64x4 => (0x1a, self == Insertf64x4, 1),
            Extractf32x8 | Extractf64x4 => (0x1b, self == Extractf64x4, 1),
            Cvtps2ph => (0x1d, false, 1),
            Pcmpud | Pcmpuq => (0x1e, self == Pcmpuq, 1),
            Pcmpd | Pcmpq => (0x1f, self == Pcmpq, 1),
            Pinsrb => (0x20, r64(if legacy { 1 } else { 2 }), 1),
            Insertps => (0x21, false, 1),
            Pinsrd | Pinsrq => (0x22, self == Pinsrq, 1),
            Shuff32x4 | Shuff64x2 => (0x23, self == Shuff64x2, 1),
            Pternlogd | Pternlogq => (0x25, self == Pternlogq, 1),
            Getmant(s) => by_shape(0x26, s),
            Getmantph => (0x26, false, 0),
            Getmantsh => (0x27, false, 0),
            Kshiftr | Kshiftl if vex => (
                0x30 + 2 * u8::from(self == Kshiftl) + u8::from(bits >= 32),
                matches!(bits, 16 | 64),
                1,
            ),
            Inserti128 | Extracti128 if vex => (0x38 + u8::from(self == Extracti128), false, 1),
            Inserti32x4 | Inserti64x2 if ev => (0x38, self == Inserti64x2, 1),
            Extracti32x4 | Extracti64x2 if ev => (0x39, self == Extracti64x2, 1),
            Inserti32x8 | Inserti64x4 => (0x3a, self == Inserti64x4, 1),
            Extracti32x8 | Extracti64x4 => (0x3b, self == Extracti64x4, 1),
            Pcmpub | Pcmpuw => (0x3e, self == Pcmpuw, 1),
            Pcmpb | Pcmpw => (0x3f, self == Pcmpw, 1),
            Dpps => (0x40, false, 1),
            Dppd => (0x41, false, 1),
            Mpsadbw => (0x42, false, if ev { 2 } else { 1 }),
            Minmax(s) if ev => by_shape(0x52, s),
            Minmaxph if ev => (0x52, false, 0),
            Minmaxsh if ev => (0x53, false, 0),
            Minmaxbf16 if ev => (0x52, false, 3),
            Dbpsadbw if ev => (0x42, false, 1),
            Shufi32x4 | Shufi64x2 => (0x43, self == Shufi64x2, 1),
            Pclmulqdq => (0x44, false, 1),
            Perm2i128 => (0x46, false, 1),
            Permil2ps | Permil2pd => (
                0x48 + u8::from(self == Permil2pd),
                matches!(ops.get(3), Some(Operand::Mem(_))),
                1,
            ),
            Blendvps => (0x4a, false, 1),
            Blendvpd => (0x4b, false, 1),
            Pblendvb => (0x4c, false, 1),
            Range(s) => by_shape(0x50, s),
            Fixupimm(s) => by_shape(0x54, s),
            Reduce(s) => by_shape(0x56, s),
            Reduceph => (0x56, false, 0),
            Reducesh => (0x57, false, 0),
            Fma4(op, s) => (
                fma4(op, s)?,
                !matches!(ops.get(2), Some(Operand::Mem(_))),
                1,
            ),
            Pcmpestrm | Pcmpestrm64 => (0x60, self == Pcmpestrm64, 1),
            Pcmpestri | Pcmpestri64 => (0x61, self == Pcmpestri64, 1),
            Pcmpistrm => (0x62, false, 1),
            Pcmpistri => (0x63, false, 1),
            Fpclass(s) => by_shape(0x66, s),
            Fpclassph => (0x66, false, 0),
            Fpclasssh => (0x67, false, 0),
            Pshldw => (0x70, true, 1),
            Pshldd | Pshldq => (0x71, self == Pshldq, 1),
            Pshrdw => (0x72, true, 1),
            Pshrdd | Pshrdq => (0x73, self == Pshrdq, 1),
            Cmpph => (0xc2, false, 0),
            Cmpsh => (0xc2, false, 2),
            Sha1rnds4 => (0xcc, false, 0),
            Gf2p8affineqb | Gf2p8affineinvqb => {
                (0xce + u8::from(self == Gf2p8affineinvqb), !legacy, 1)
            }
            Sm3rnds2 => (0xde, false, 1),
            Aeskeygenassist => (0xdf, false, 1),
            Hreset if legacy => (0xf0, false, 2),
            Rorx if vex => (0xf0, bits == 64, 3),
            _ => return Err(Error::Operand),
        };
        let op = map | u16::from(b);
        let group = map3a::group(op, pp, w, ev, 64);
        construct::make(p, op, group, (bits / 8) as u8, mods, ops)
    }
}
