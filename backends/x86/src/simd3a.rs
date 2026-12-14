//! Construction of map 0F3A. Reuse common vector selectors and the same
//! prefix, width, slot, register and tuple checks as decode and editing.
use super::*;

/// Operations with the trailing byte on map 0F3A. The encoding selects a
/// legacy or V-prefixed mnemonic only where both have the same meaning.
/// Each variant names its mandatory prefix, 0F3A opcode byte and, where fixed,
/// its W bit. A variant requested in an encoding it is restricted from (for
/// example "EVEX only") makes [`Simd3a::build`] return `Error::Operand`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Simd3a {
    /// VPERMQ (66 0F3A 00 W1): permute qwords within each 256-bit group by the
    /// immediate.
    Permq,
    /// VPERMPD (66 0F3A 01 W1): permute double-precision values within each 256-bit
    /// group by the immediate.
    Permpd,
    /// VPBLENDD (66 0F3A 02): blend dwords selected by the immediate.
    Pblendd,
    /// VALIGND (66 0F3A 03 W0): shift the concatenated sources right by whole dwords.
    Alignd,
    /// VALIGNQ (66 0F3A 03 W1): shift the concatenated sources right by whole qwords.
    Alignq,
    /// VPERMILPS (66 0F3A 04): permute single-precision values within 128-bit lanes by
    /// the immediate.
    Permilps,
    /// VPERMILPD (66 0F3A 05, W1 under EVEX): permute double-precision values within
    /// 128-bit lanes by the immediate.
    Permilpd,
    /// VPERM2F128 (66 0F3A 06): select 128-bit floating-point lanes from two sources.
    Perm2f128,
    /// ROUNDPS, ROUNDPD, ROUNDSS or ROUNDSD and their VEX forms (66 0F3A 08 to 0B, not
    /// EVEX): round to an integral value by the immediate's rounding control.
    Round(FloatShape),
    /// VRNDSCALEPS, PD, SS or SD (66 0F3A 08 to 0B, EVEX only; W1 for double
    /// precision): round to the number of fraction bits given by the immediate.
    Rndscale(FloatShape),
    /// VRNDSCALEPH (NP 0F3A 08): FP16 form of [`Simd3a::Rndscale`].
    Rndscaleph,
    /// VRNDSCALESH (NP 0F3A 0A): scalar FP16 form of [`Simd3a::Rndscale`].
    Rndscalesh,
    /// BLENDPS or VBLENDPS (66 0F3A 0C): blend single-precision values selected by the
    /// immediate.
    Blendps,
    /// BLENDPD or VBLENDPD (66 0F3A 0D): blend double-precision values selected by the
    /// immediate.
    Blendpd,
    /// PBLENDW or VPBLENDW (66 0F3A 0E): blend words selected by the immediate.
    Pblendw,
    /// PALIGNR or VPALIGNR (66 0F3A 0F; no prefix for the 64-bit MMX form): shift the
    /// concatenated sources right by the immediate byte count.
    Palignr,
    /// PEXTRB or VPEXTRB (66 0F3A 14): extract a byte. A 64-bit register destination
    /// sets W1.
    Pextrb,
    /// PEXTRW or VPEXTRW (66 0F3A 15): extract a word. A 64-bit register destination
    /// sets W1.
    Pextrw,
    /// PEXTRD or VPEXTRD (66 0F3A 16 W0): extract a dword.
    Pextrd,
    /// PEXTRQ or VPEXTRQ (66 0F3A 16 W1): extract a qword.
    Pextrq,
    /// EXTRACTPS or VEXTRACTPS (66 0F3A 17): extract one single-precision value. A
    /// 64-bit register destination sets W1.
    Extractps,
    /// VINSERTF128 (66 0F3A 18, VEX only): insert 128 bits of floating-point data.
    Insertf128,
    /// VEXTRACTF128 (66 0F3A 19, VEX only): extract 128 bits of floating-point data.
    Extractf128,
    /// VINSERTF32X4 (66 0F3A 18 W0, EVEX only): insert four single-precision values.
    Insertf32x4,
    /// VINSERTF64X2 (66 0F3A 18 W1, EVEX only): insert two double-precision values.
    Insertf64x2,
    /// VINSERTF32X8 (66 0F3A 1A W0): insert eight single-precision values.
    Insertf32x8,
    /// VINSERTF64X4 (66 0F3A 1A W1): insert four double-precision values.
    Insertf64x4,
    /// VEXTRACTF32X4 (66 0F3A 19 W0, EVEX only): extract four single-precision values.
    Extractf32x4,
    /// VEXTRACTF64X2 (66 0F3A 19 W1, EVEX only): extract two double-precision values.
    Extractf64x2,
    /// VEXTRACTF32X8 (66 0F3A 1B W0): extract eight single-precision values.
    Extractf32x8,
    /// VEXTRACTF64X4 (66 0F3A 1B W1): extract four double-precision values.
    Extractf64x4,
    /// VCVTPS2PH (66 0F3A 1D): convert single-precision values to FP16 with the
    /// immediate's rounding control.
    Cvtps2ph,
    /// VPCMPUD (66 0F3A 1E W0): compare unsigned dwords by the immediate predicate into
    /// a mask register.
    Pcmpud,
    /// VPCMPUQ (66 0F3A 1E W1): compare unsigned qwords by the immediate predicate into
    /// a mask register.
    Pcmpuq,
    /// VPCMPD (66 0F3A 1F W0): compare signed dwords by the immediate predicate into a
    /// mask register.
    Pcmpd,
    /// VPCMPQ (66 0F3A 1F W1): compare signed qwords by the immediate predicate into a
    /// mask register.
    Pcmpq,
    /// PINSRB or VPINSRB (66 0F3A 20): insert a byte. A 64-bit register source sets W1.
    Pinsrb,
    /// INSERTPS or VINSERTPS (66 0F3A 21): insert one single-precision value and zero
    /// the elements the immediate selects.
    Insertps,
    /// PINSRD or VPINSRD (66 0F3A 22 W0): insert a dword.
    Pinsrd,
    /// PINSRQ or VPINSRQ (66 0F3A 22 W1): insert a qword.
    Pinsrq,
    /// VSHUFF32X4 (66 0F3A 23 W0): shuffle 128-bit groups of single-precision values.
    Shuff32x4,
    /// VSHUFF64X2 (66 0F3A 23 W1): shuffle 128-bit groups of double-precision values.
    Shuff64x2,
    /// VPTERNLOGD (66 0F3A 25 W0): bitwise ternary logic on dwords, with the immediate
    /// as the truth table.
    Pternlogd,
    /// VPTERNLOGQ (66 0F3A 25 W1): bitwise ternary logic on qwords, with the immediate
    /// as the truth table.
    Pternlogq,
    /// VGETMANTPS, PD, SS or SD (66 0F3A 26 packed or 27 scalar; W1 for double
    /// precision): extract normalized mantissas.
    Getmant(FloatShape),
    /// VGETMANTPH (NP 0F3A 26): FP16 form of [`Simd3a::Getmant`].
    Getmantph,
    /// VGETMANTSH (NP 0F3A 27): scalar FP16 form of [`Simd3a::Getmant`].
    Getmantsh,
    /// KSHIFTRB, W, D or Q (VEX 66 0F3A 30 or 31, VEX only): shift a mask register
    /// right. The width in bits selects the suffix.
    Kshiftr,
    /// KSHIFTLB, W, D or Q (VEX 66 0F3A 32 or 33, VEX only): shift a mask register
    /// left. The width in bits selects the suffix.
    Kshiftl,
    /// VINSERTI128 (66 0F3A 38, VEX only): insert 128 bits of integer data.
    Inserti128,
    /// VEXTRACTI128 (66 0F3A 39, VEX only): extract 128 bits of integer data.
    Extracti128,
    /// VINSERTI32X4 (66 0F3A 38 W0, EVEX only): insert four dwords.
    Inserti32x4,
    /// VINSERTI64X2 (66 0F3A 38 W1, EVEX only): insert two qwords.
    Inserti64x2,
    /// VINSERTI32X8 (66 0F3A 3A W0): insert eight dwords.
    Inserti32x8,
    /// VINSERTI64X4 (66 0F3A 3A W1): insert four qwords.
    Inserti64x4,
    /// VEXTRACTI32X4 (66 0F3A 39 W0, EVEX only): extract four dwords.
    Extracti32x4,
    /// VEXTRACTI64X2 (66 0F3A 39 W1, EVEX only): extract two qwords.
    Extracti64x2,
    /// VEXTRACTI32X8 (66 0F3A 3B W0): extract eight dwords.
    Extracti32x8,
    /// VEXTRACTI64X4 (66 0F3A 3B W1): extract four qwords.
    Extracti64x4,
    /// VPCMPUB (66 0F3A 3E W0): compare unsigned bytes by the immediate predicate into
    /// a mask register.
    Pcmpub,
    /// VPCMPUW (66 0F3A 3E W1): compare unsigned words by the immediate predicate into
    /// a mask register.
    Pcmpuw,
    /// VPCMPB (66 0F3A 3F W0): compare signed bytes by the immediate predicate into a
    /// mask register.
    Pcmpb,
    /// VPCMPW (66 0F3A 3F W1): compare signed words by the immediate predicate into a
    /// mask register.
    Pcmpw,
    /// DPPS or VDPPS (66 0F3A 40): single-precision dot product under the immediate's
    /// input and output masks.
    Dpps,
    /// DPPD or VDPPD (66 0F3A 41): double-precision dot product under the immediate's
    /// input and output masks.
    Dppd,
    /// MPSADBW or VMPSADBW (66 0F3A 42; F3 under EVEX): multiple sums of absolute byte
    /// differences.
    Mpsadbw,
    /// VDBPSADBW (66 0F3A 42, EVEX only): double-block sums of absolute byte
    /// differences.
    Dbpsadbw,
    /// VSHUFI32X4 (66 0F3A 43 W0): shuffle 128-bit groups of dwords.
    Shufi32x4,
    /// VSHUFI64X2 (66 0F3A 43 W1): shuffle 128-bit groups of qwords.
    Shufi64x2,
    /// PCLMULQDQ or VPCLMULQDQ (66 0F3A 44): carry-less multiply of the qwords the
    /// immediate selects.
    Pclmulqdq,
    /// VPERM2I128 (66 0F3A 46): select 128-bit integer lanes from two sources.
    Perm2i128,
    /// VPERMIL2PS (66 0F3A 48): AMD two-source single-precision permute with a
    /// register selector. A memory fourth operand sets W1.
    Permil2ps,
    /// VPERMIL2PD (66 0F3A 49): AMD two-source double-precision permute with a
    /// register selector. A memory fourth operand sets W1.
    Permil2pd,
    /// VBLENDVPS (66 0F3A 4A): blend single-precision values by the sign bits of a
    /// register selector.
    Blendvps,
    /// VBLENDVPD (66 0F3A 4B): blend double-precision values by the sign bits of a
    /// register selector.
    Blendvpd,
    /// VPBLENDVB (66 0F3A 4C): blend bytes by the sign bits of a register selector.
    Pblendvb,
    /// VRANGEPS, PD, SS or SD (66 0F3A 50 packed or 51 scalar; W1 for double
    /// precision): range restriction selected by the immediate.
    Range(FloatShape),
    /// VMINMAXPS, PD, SS or SD (66 0F3A 52 packed or 53 scalar, EVEX only; W1 for
    /// double precision): IEEE 754-2019 minimum or maximum selected by the immediate.
    Minmax(FloatShape),
    /// VMINMAXPH (NP 0F3A 52, EVEX only): FP16 form of [`Simd3a::Minmax`].
    Minmaxph,
    /// VMINMAXSH (NP 0F3A 53, EVEX only): scalar FP16 form of [`Simd3a::Minmax`].
    Minmaxsh,
    /// VMINMAXBF16 (F2 0F3A 52, EVEX only): BF16 form of [`Simd3a::Minmax`].
    Minmaxbf16,
    /// VFIXUPIMMPS, PD, SS or SD (66 0F3A 54 packed or 55 scalar; W1 for double
    /// precision): fix up special values by a table and the immediate.
    Fixupimm(FloatShape),
    /// VREDUCEPS, PD, SS or SD (66 0F3A 56 packed or 57 scalar; W1 for double
    /// precision): subtract the value rounded to the immediate's fraction bits.
    Reduce(FloatShape),
    /// VREDUCEPH (NP 0F3A 56): FP16 form of [`Simd3a::Reduce`].
    Reduceph,
    /// VREDUCESH (NP 0F3A 57): scalar FP16 form of [`Simd3a::Reduce`].
    Reducesh,
    /// AMD FMA4 VFMADD, VFMSUB, VFNMADD, VFNMSUB, VFMADDSUB or VFMSUBADD (66 0F3A 5C to
    /// 7F). W1 unless the third operand is memory. A scalar shape with
    /// [`FmaOp::AddSub`] or [`FmaOp::SubAdd`] returns `Error::Operand`.
    Fma4(FmaOp, FloatShape),
    /// PCMPESTRM or VPCMPESTRM (66 0F3A 60 W0): explicit-length string compare,
    /// returning a mask in XMM0.
    Pcmpestrm,
    /// PCMPESTRM or VPCMPESTRM with W1 (66 0F3A 60): 64-bit RAX and RDX lengths.
    Pcmpestrm64,
    /// PCMPESTRI or VPCMPESTRI (66 0F3A 61 W0): explicit-length string compare,
    /// returning an index in ECX.
    Pcmpestri,
    /// PCMPESTRI or VPCMPESTRI with W1 (66 0F3A 61): 64-bit RAX and RDX lengths.
    Pcmpestri64,
    /// PCMPISTRM or VPCMPISTRM (66 0F3A 62): implicit-length string compare, returning
    /// a mask in XMM0.
    Pcmpistrm,
    /// PCMPISTRI or VPCMPISTRI (66 0F3A 63): implicit-length string compare, returning
    /// an index in ECX.
    Pcmpistri,
    /// VFPCLASSPS, PD, SS or SD (66 0F3A 66 packed or 67 scalar; W1 for double
    /// precision): test for the value classes the immediate selects, into a mask.
    Fpclass(FloatShape),
    /// VFPCLASSPH (NP 0F3A 66): FP16 form of [`Simd3a::Fpclass`].
    Fpclassph,
    /// VFPCLASSSH (NP 0F3A 67): scalar FP16 form of [`Simd3a::Fpclass`].
    Fpclasssh,
    /// VPSHLDW (66 0F3A 70 W1): concatenate word pairs and shift left by the immediate.
    Pshldw,
    /// VPSHLDD (66 0F3A 71 W0): concatenate dword pairs and shift left by the immediate.
    Pshldd,
    /// VPSHLDQ (66 0F3A 71 W1): concatenate qword pairs and shift left by the immediate.
    Pshldq,
    /// VPSHRDW (66 0F3A 72 W1): concatenate word pairs and shift right by the immediate.
    Pshrdw,
    /// VPSHRDD (66 0F3A 73 W0): concatenate dword pairs and shift right by the
    /// immediate.
    Pshrdd,
    /// VPSHRDQ (66 0F3A 73 W1): concatenate qword pairs and shift right by the
    /// immediate.
    Pshrdq,
    /// VCMPPH (NP 0F3A C2): compare FP16 values by the immediate predicate into a mask.
    Cmpph,
    /// VCMPSH (F3 0F3A C2): compare scalar FP16 values by the immediate predicate into
    /// a mask.
    Cmpsh,
    /// SHA1RNDS4 (NP 0F3A CC): four SHA-1 rounds with the function the immediate
    /// selects.
    Sha1rnds4,
    /// GF2P8AFFINEQB or VGF2P8AFFINEQB (66 0F3A CE; W1 except legacy): affine
    /// transformation of bytes in GF(2^8).
    Gf2p8affineqb,
    /// GF2P8AFFINEINVQB or VGF2P8AFFINEINVQB (66 0F3A CF; W1 except legacy): affine
    /// transformation of the GF(2^8) inverses of bytes.
    Gf2p8affineinvqb,
    /// VSM3RNDS2 (66 0F3A DE): two SM3 compression rounds.
    Sm3rnds2,
    /// AESKEYGENASSIST or VAESKEYGENASSIST (66 0F3A DF): AES round key generation
    /// assist with the immediate round constant.
    Aeskeygenassist,
    /// HRESET (F3 0F3A F0, legacy only): processor history reset for the components
    /// selected in EAX. Build it with width 8.
    Hreset,
    /// RORX (VEX F2 0F3A F0, VEX only): rotate right by the immediate without
    /// affecting flags. Width 64 sets W1.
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
