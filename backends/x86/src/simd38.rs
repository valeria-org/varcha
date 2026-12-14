//! Typed construction for 0F38. The shared recipe checks vector lengths,
//! operand kinds, feature requirements and decorators before returning.
use super::*;

/// The vector prefix family requested from a typed constructor such as
/// [`Simd38::build`] or [`crate::Simd3a::build`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VectorEncoding {
    /// Legacy SSE encoding with a mandatory prefix and no VEX or EVEX prefix.
    Legacy,
    /// VEX encoding.
    Vex,
    /// EVEX encoding with the given mask, zeroing, broadcast and rounding
    /// decorators. Invalid decorators make the constructor return
    /// `Error::Operand` (see [`EvexOptions::modifiers`]).
    Evex(EvexOptions),
}

/// Operand order of a fused multiply-add, named by the Intel 132, 213 and
/// 231 mnemonic suffixes. Operands are numbered in Intel order: 1 is the
/// destination, 2 the VEX.vvvv source and 3 the register or memory source.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FmaOrder {
    /// Multiply operands 1 and 3, then add operand 2 (opcodes 0F38 9x).
    Order132,
    /// Multiply operands 2 and 1, then add operand 3 (opcodes 0F38 Ax).
    Order213,
    /// Multiply operands 2 and 3, then add operand 1 (opcodes 0F38 Bx).
    Order231,
}
/// The add or subtract step of a fused multiply-add.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FmaOp {
    /// VFMADD: add to the product.
    Add,
    /// VFMSUB: subtract from the product.
    Sub,
    /// VFNMADD: add to the negated product.
    NegAdd,
    /// VFNMSUB: subtract from the negated product.
    NegSub,
    /// VFMADDSUB: alternately subtract (even elements) and add (odd elements).
    /// Packed shapes only; a scalar shape returns `Error::Operand`.
    AddSub,
    /// VFMSUBADD: alternately add (even elements) and subtract (odd elements).
    /// Packed shapes only; a scalar shape returns `Error::Operand`.
    SubAdd,
}
/// Element type and packing of a floating-point vector operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FloatShape {
    /// Packed single precision (PS), encoded with W0.
    Ps,
    /// Packed double precision (PD), encoded with W1.
    Pd,
    /// Scalar single precision (SS), encoded with W0.
    Ss,
    /// Scalar double precision (SD), encoded with W1.
    Sd,
}
/// A VEX or EVEX fused multiply-add from map 0F38, such as VFMADD231PS.
/// Build it with [`Fma::build`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Fma {
    /// The add or subtract step.
    pub op: FmaOp,
    /// Which operands are multiplied and which is added.
    pub order: FmaOrder,
    /// Element type and packing. Double precision sets W1.
    pub shape: FloatShape,
}

impl Fma {
    pub(super) fn fields(self) -> Result<(u8, bool)> {
        let scalar = matches!(self.shape, FloatShape::Ss | FloatShape::Sd);
        let w = matches!(self.shape, FloatShape::Pd | FloatShape::Sd);
        let base = match self.order {
            FmaOrder::Order132 => 0x90,
            FmaOrder::Order213 => 0xa0,
            FmaOrder::Order231 => 0xb0,
        };
        let variant = match self.op {
            FmaOp::AddSub if !scalar => 6,
            FmaOp::SubAdd if !scalar => 7,
            FmaOp::Add => 8,
            FmaOp::Sub => 10,
            FmaOp::NegAdd => 12,
            FmaOp::NegSub => 14,
            _ => return Err(Error::Operand),
        };
        Ok((base + variant + u8::from(scalar), w))
    }
    /// Explicit destination/accumulator, VEX.vvvv source and register or memory
    /// source, in Intel order. Some(options) requests EVEX, None requests VEX.
    pub fn build(
        self,
        p: Profile,
        dst: Register,
        src1: Register,
        src2: Operand<'_>,
        options: Option<EvexOptions>,
    ) -> Result<Instruction<'static>> {
        let (b, w) = self.fields()?;
        construct::make(
            p,
            map38::VEX | u16::from(b),
            map38::group(b, 1, w, options.is_some()),
            (dst.bits() / 8) as u8,
            options.map_or(Ok(0), EvexOptions::modifiers)?,
            &[dst.into(), src1.into(), src2],
        )
    }
}

/// Width pairs for zero/sign extension or reversed for narrowing.
/// The discriminant is added to the base opcode, so the pairs follow the
/// opcode order of PMOVSX, PMOVZX and the EVEX narrowing moves. Narrowing
/// reads the pair in reverse: `ByteWord` narrows words to bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum WidthPair {
    /// Bytes and words (BW, or WB when narrowing). Opcode offset 0.
    ByteWord,
    /// Bytes and dwords (BD, or DB when narrowing). Opcode offset 1.
    ByteDword,
    /// Bytes and qwords (BQ, or QB when narrowing). Opcode offset 2.
    ByteQword,
    /// Words and dwords (WD, or DW when narrowing). Opcode offset 3.
    WordDword,
    /// Words and qwords (WQ, or QW when narrowing). Opcode offset 4.
    WordQword,
    /// Dwords and qwords (DQ, or QD when narrowing). Opcode offset 5.
    DwordQword,
}

/// Element granularity for the writemask on a vector read-shared load.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Vmovrs {
    /// VMOVRSB: byte elements.
    Byte,
    /// VMOVRSW: word elements.
    Word,
    /// VMOVRSD: dword elements.
    Dword,
    /// VMOVRSQ: qword elements.
    Qword,
}

impl Vmovrs {
    /// The memory operand spans the full vector, including masked forms.
    pub fn build(
        self,
        p: Profile,
        destination: Register,
        source: Memory,
        options: EvexOptions,
    ) -> Result<Instruction<'static>> {
        let g = match self {
            Self::Byte => 3,
            Self::Word => 7,
            Self::Dword => 2,
            Self::Qword => 6,
        };
        construct::make(
            p,
            0xe6f,
            g,
            (destination.bits() / 8) as u8,
            options.modifiers()?,
            &[destination.into(), Operand::Mem(source)],
        )
    }
}

/// 0F38 operations shared by one or more vector encodings. Choose the prefix
/// family independently. For example, Pshufb can request either PSHUFB or
/// VPSHUFB. Mask registers are explicit operands, separate from a writemask.
/// Each variant names its mandatory prefix, 0F38 opcode byte and, where fixed,
/// its W bit. A variant requested in an encoding it is restricted from (for
/// example "legacy only") makes [`Simd38::build`] return `Error::Operand`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Simd38 {
    /// SHA1NEXTE (NP 0F38 C8, legacy only): SHA-1 state variable E after four rounds.
    Sha1nexte,
    /// SHA1MSG1 (NP 0F38 C9, legacy only): intermediate SHA-1 message schedule step.
    Sha1msg1,
    /// SHA1MSG2 (NP 0F38 CA, legacy only): final SHA-1 message schedule step.
    Sha1msg2,
    /// SHA256RNDS2 (NP 0F38 CB, legacy only): two SHA-256 rounds, with the message
    /// and round constants in the implicit XMM0.
    Sha256rnds2,
    /// SHA256MSG1 (NP 0F38 CC, legacy only): intermediate SHA-256 message schedule step.
    Sha256msg1,
    /// SHA256MSG2 (NP 0F38 CD, legacy only): final SHA-256 message schedule step.
    Sha256msg2,
    /// VSHA512RNDS2 (VEX F2 0F38 CB, VEX only): two SHA-512 rounds.
    Sha512rnds2,
    /// VSHA512MSG1 (VEX F2 0F38 CC, VEX only): intermediate SHA-512 message schedule step.
    Sha512msg1,
    /// VSHA512MSG2 (VEX F2 0F38 CD, VEX only): final SHA-512 message schedule step.
    Sha512msg2,
    /// GF2P8MULB or VGF2P8MULB (66 0F38 CF, legacy or VEX): multiply bytes in GF(2^8).
    /// Build the EVEX form with [`crate::Evex38`].
    Gf2p8mulb,
    /// AESIMC or VAESIMC (66 0F38 DB, legacy or VEX): AES InvMixColumns of a round key.
    Aesimc,
    /// AESENC or VAESENC (66 0F38 DC, legacy or VEX): one AES encryption round.
    /// Build the EVEX form with [`crate::Evex38`].
    Aesenc,
    /// AESENCLAST or VAESENCLAST (66 0F38 DD, legacy or VEX): the last AES encryption round.
    Aesenclast,
    /// AESDEC or VAESDEC (66 0F38 DE, legacy or VEX): one AES decryption round.
    Aesdec,
    /// AESDECLAST or VAESDECLAST (66 0F38 DF, legacy or VEX): the last AES decryption round.
    Aesdeclast,
    /// VSM3MSG1 (VEX NP 0F38 DA, VEX only): initial SM3 message schedule step.
    Sm3msg1,
    /// VSM3MSG2 (VEX 66 0F38 DA, VEX only): final SM3 message schedule step.
    Sm3msg2,
    /// VSM4KEY4 (F3 0F38 DA, VEX or EVEX): four rounds of SM4 key expansion.
    Sm4key4,
    /// VSM4RNDS4 (F2 0F38 DA, VEX or EVEX): four SM4 encryption rounds.
    Sm4rnds4,
    /// VPDPBUUD (NP 0F38 50, VEX or EVEX): unsigned bytes times unsigned bytes,
    /// summed into dword accumulators.
    Pdpbuud,
    /// VPDPBUUDS (NP 0F38 51, VEX or EVEX): as [`Simd38::Pdpbuud`] with saturation.
    Pdpbuuds,
    /// VPDPBSUD (F3 0F38 50, VEX or EVEX): signed bytes times unsigned bytes,
    /// summed into dword accumulators.
    Pdpbsud,
    /// VPDPBSUDS (F3 0F38 51, VEX or EVEX): as [`Simd38::Pdpbsud`] with saturation.
    Pdpbsuds,
    /// VPDPBSSD (F2 0F38 50, VEX or EVEX): signed bytes times signed bytes,
    /// summed into dword accumulators.
    Pdpbssd,
    /// VPDPBSSDS (F2 0F38 51, VEX or EVEX): as [`Simd38::Pdpbssd`] with saturation.
    Pdpbssds,
    /// VPDPWUUD (NP 0F38 D2, VEX or EVEX): unsigned words times unsigned words,
    /// summed into dword accumulators.
    Pdpwuud,
    /// VPDPWUUDS (NP 0F38 D3, VEX or EVEX): as [`Simd38::Pdpwuud`] with saturation.
    Pdpwuuds,
    /// VPDPWUSD (66 0F38 D2, VEX or EVEX): unsigned words times signed words,
    /// summed into dword accumulators.
    Pdpwusd,
    /// VPDPWUSDS (66 0F38 D3, VEX or EVEX): as [`Simd38::Pdpwusd`] with saturation.
    Pdpwusds,
    /// VPDPWSUD (F3 0F38 D2, VEX or EVEX): signed words times unsigned words,
    /// summed into dword accumulators.
    Pdpwsud,
    /// VPDPWSUDS (F3 0F38 D3, VEX or EVEX): as [`Simd38::Pdpwsud`] with saturation.
    Pdpwsuds,
    /// VCVTNEOPH2PS (VEX NP 0F38 B0, VEX only): convert the odd FP16 elements to FP32.
    Cvtneoph2ps,
    /// VCVTNEEPH2PS (VEX 66 0F38 B0, VEX only): convert the even FP16 elements to FP32.
    Cvtneeph2ps,
    /// VCVTNEEBF162PS (VEX F3 0F38 B0, VEX only): convert the even BF16 elements to FP32.
    Cvtneebf162ps,
    /// VCVTNEOBF162PS (VEX F2 0F38 B0, VEX only): convert the odd BF16 elements to FP32.
    Cvtneobf162ps,
    /// VBCSTNESH2PS (VEX 66 0F38 B1, VEX only): broadcast one FP16 value as FP32.
    Bcstnesh2ps,
    /// VBCSTNEBF162PS (VEX F3 0F38 B1, VEX only): broadcast one BF16 value as FP32.
    Bcstnebf162ps,
    /// VPGATHERDD (VEX 66 0F38 90 W0, VEX only): gather dwords with dword indexes
    /// under a vector mask.
    Pgatherdd,
    /// VPGATHERDQ (VEX 66 0F38 90 W1, VEX only): gather qwords with dword indexes.
    Pgatherdq,
    /// VPGATHERQD (VEX 66 0F38 91 W0, VEX only): gather dwords with qword indexes.
    Pgatherqd,
    /// VPGATHERQQ (VEX 66 0F38 91 W1, VEX only): gather qwords with qword indexes.
    Pgatherqq,
    /// VGATHERDPS (VEX 66 0F38 92 W0, VEX only): gather single-precision values with
    /// dword indexes.
    Gatherdps,
    /// VGATHERDPD (VEX 66 0F38 92 W1, VEX only): gather double-precision values with
    /// dword indexes.
    Gatherdpd,
    /// VGATHERQPS (VEX 66 0F38 93 W0, VEX only): gather single-precision values with
    /// qword indexes.
    Gatherqps,
    /// VGATHERQPD (VEX 66 0F38 93 W1, VEX only): gather double-precision values with
    /// qword indexes.
    Gatherqpd,
    /// PBLENDVB (66 0F38 10, legacy only): blend bytes selected by the sign bits of
    /// the implicit XMM0.
    Pblendvb,
    /// BLENDVPS (66 0F38 14, legacy only): blend single-precision values selected by
    /// the sign bits of the implicit XMM0.
    Blendvps,
    /// BLENDVPD (66 0F38 15, legacy only): blend double-precision values selected by
    /// the sign bits of the implicit XMM0.
    Blendvpd,
    /// PSHUFB or VPSHUFB (66 0F38 00): shuffle bytes by the indexes in the second source.
    Pshufb,
    /// PHADDW or VPHADDW (66 0F38 01): add horizontally adjacent words.
    Phaddw,
    /// PHADDD or VPHADDD (66 0F38 02): add horizontally adjacent dwords.
    Phaddd,
    /// PHADDSW or VPHADDSW (66 0F38 03): add adjacent words with signed saturation.
    Phaddsw,
    /// PMADDUBSW or VPMADDUBSW (66 0F38 04): multiply unsigned by signed bytes and add
    /// adjacent products into words with signed saturation.
    Pmaddubsw,
    /// PHSUBW or VPHSUBW (66 0F38 05): subtract horizontally adjacent words.
    Phsubw,
    /// PHSUBD or VPHSUBD (66 0F38 06): subtract horizontally adjacent dwords.
    Phsubd,
    /// PHSUBSW or VPHSUBSW (66 0F38 07): subtract adjacent words with signed saturation.
    Phsubsw,
    /// PSIGNB or VPSIGNB (66 0F38 08): negate, keep or zero bytes by the sign of the
    /// second source.
    Psignb,
    /// PSIGNW or VPSIGNW (66 0F38 09): negate, keep or zero words by the sign of the
    /// second source.
    Psignw,
    /// PSIGND or VPSIGND (66 0F38 0A): negate, keep or zero dwords by the sign of the
    /// second source.
    Psignd,
    /// PMULHRSW or VPMULHRSW (66 0F38 0B): multiply signed words and keep the rounded,
    /// scaled high halves.
    Pmulhrsw,
    /// VPERMILPS (66 0F38 0C): permute single-precision values within 128-bit lanes by
    /// variable controls.
    Permilps,
    /// VPERMILPD (66 0F38 0D, W1 under EVEX): permute double-precision values within
    /// 128-bit lanes by variable controls.
    Permilpd,
    /// VTESTPS (66 0F38 0E): set ZF and CF from the sign bits of the AND and ANDN of
    /// single-precision values.
    Testps,
    /// VTESTPD (66 0F38 0F): set ZF and CF from the sign bits of the AND and ANDN of
    /// double-precision values.
    Testpd,
    /// VPSRLVW (66 0F38 10 W1): shift words right logically by per-element counts.
    Psrlvw,
    /// VPSRAVW (66 0F38 11 W1): shift words right arithmetically by per-element counts.
    Psravw,
    /// VPSLLVW (66 0F38 12 W1): shift words left by per-element counts.
    Psllvw,
    /// VCVTPH2PS (66 0F38 13): convert FP16 values to single precision.
    Cvtph2ps,
    /// VPRORVD (66 0F38 14 W0): rotate dwords right by per-element counts. The legacy
    /// encoding returns `Error::Operand`.
    Prorvd,
    /// VPRORVQ (66 0F38 14 W1): rotate qwords right by per-element counts.
    Prorvq,
    /// VPROLVD (66 0F38 15 W0): rotate dwords left by per-element counts. The legacy
    /// encoding returns `Error::Operand`.
    Prolvd,
    /// VPROLVQ (66 0F38 15 W1): rotate qwords left by per-element counts.
    Prolvq,
    /// VPERMPS (66 0F38 16 W0): permute single-precision values across the vector by
    /// variable indexes.
    Permps,
    /// VPERMPD (66 0F38 16 W1): permute double-precision values across the vector by
    /// variable indexes.
    Permpd,
    /// PTEST or VPTEST (66 0F38 17): set ZF and CF from the AND and ANDN of the sources.
    Ptest,
    /// PABSB or VPABSB (66 0F38 1C): absolute values of signed bytes.
    Pabsb,
    /// PABSW or VPABSW (66 0F38 1D): absolute values of signed words.
    Pabsw,
    /// PABSD or VPABSD (66 0F38 1E): absolute values of signed dwords.
    Pabsd,
    /// VPABSQ (66 0F38 1F W1): absolute values of signed qwords.
    Pabsq,
    /// PMOVSX or VPMOVSX (66 0F38 20 plus the pair's offset): sign-extend packed
    /// elements from the narrower to the wider width of the pair.
    Pmovsx(WidthPair),
    /// PMOVZX or VPMOVZX (66 0F38 30 plus the pair's offset): zero-extend packed
    /// elements from the narrower to the wider width of the pair.
    Pmovzx(WidthPair),
    /// VPMOVUS (F3 0F38 10 plus the pair's offset): narrow with unsigned saturation,
    /// for example VPMOVUSWB for [`WidthPair::ByteWord`].
    Pmovus(WidthPair),
    /// VPMOVS (F3 0F38 20 plus the pair's offset): narrow with signed saturation,
    /// for example VPMOVSWB for [`WidthPair::ByteWord`].
    Pmovs(WidthPair),
    /// VPMOV (F3 0F38 30 plus the pair's offset): narrow by truncation, for example
    /// VPMOVWB for [`WidthPair::ByteWord`].
    Pmov(WidthPair),
    /// VPTESTMB (66 0F38 26 W0): set a mask bit where the AND of two bytes is nonzero.
    Ptestmb,
    /// VPTESTMW (66 0F38 26 W1): set a mask bit where the AND of two words is nonzero.
    Ptestmw,
    /// VPTESTMD (66 0F38 27 W0): set a mask bit where the AND of two dwords is nonzero.
    Ptestmd,
    /// VPTESTMQ (66 0F38 27 W1): set a mask bit where the AND of two qwords is nonzero.
    Ptestmq,
    /// VPTESTNMB (F3 0F38 26 W0): set a mask bit where the AND of two bytes is zero.
    Ptestnmb,
    /// VPTESTNMW (F3 0F38 26 W1): set a mask bit where the AND of two words is zero.
    Ptestnmw,
    /// VPTESTNMD (F3 0F38 27 W0): set a mask bit where the AND of two dwords is zero.
    Ptestnmd,
    /// VPTESTNMQ (F3 0F38 27 W1): set a mask bit where the AND of two qwords is zero.
    Ptestnmq,
    /// PMULDQ or VPMULDQ (66 0F38 28, W1 under EVEX): multiply the low signed dword of
    /// each qword into a qword product.
    Pmuldq,
    /// PCMPEQQ or VPCMPEQQ (66 0F38 29, W1 under EVEX): compare qwords for equality.
    Pcmpeqq,
    /// MOVNTDQA or VMOVNTDQA (66 0F38 2A): non-temporal hinted aligned vector load.
    Movntdqa,
    /// PACKUSDW or VPACKUSDW (66 0F38 2B): pack signed dwords into words with unsigned
    /// saturation.
    Packusdw,
    /// VSCALEFPS (66 0F38 2C W0, EVEX only): scale single-precision values by powers of
    /// two taken from the second source.
    Scalefps,
    /// VSCALEFPD (66 0F38 2C W1, EVEX only): scale double-precision values by powers of
    /// two taken from the second source.
    Scalefpd,
    /// VSCALEFSS (66 0F38 2D W0, EVEX only): scalar single-precision form of
    /// [`Simd38::Scalefps`].
    Scalefss,
    /// VSCALEFSD (66 0F38 2D W1, EVEX only): scalar double-precision form of
    /// [`Simd38::Scalefpd`].
    Scalefsd,
    /// VPMOVM2B (F3 0F38 28 W0): set each byte to all ones or zero from a mask bit.
    Pmovm2b,
    /// VPMOVM2W (F3 0F38 28 W1): set each word to all ones or zero from a mask bit.
    Pmovm2w,
    /// VPMOVM2D (F3 0F38 38 W0): set each dword to all ones or zero from a mask bit.
    Pmovm2d,
    /// VPMOVM2Q (F3 0F38 38 W1): set each qword to all ones or zero from a mask bit.
    Pmovm2q,
    /// VPMOVB2M (F3 0F38 29 W0): copy the sign bit of each byte into a mask register.
    Pmovb2m,
    /// VPMOVW2M (F3 0F38 29 W1): copy the sign bit of each word into a mask register.
    Pmovw2m,
    /// VPMOVD2M (F3 0F38 39 W0): copy the sign bit of each dword into a mask register.
    Pmovd2m,
    /// VPMOVQ2M (F3 0F38 39 W1): copy the sign bit of each qword into a mask register.
    Pmovq2m,
    /// VPBROADCASTMB2Q (F3 0F38 2A W1): broadcast the low byte of a mask register to
    /// every qword.
    Pbroadcastmb2q,
    /// VPBROADCASTMW2D (F3 0F38 3A W0): broadcast the low word of a mask register to
    /// every dword.
    Pbroadcastmw2d,
    /// VPERMD (66 0F38 36 W0): permute dwords across the vector by variable indexes.
    Permd,
    /// VPERMQ (66 0F38 36 W1): permute qwords across the vector by variable indexes.
    Permq,
    /// PCMPGTQ or VPCMPGTQ (66 0F38 37, W1 under EVEX): compare signed qwords for
    /// greater than.
    Pcmpgtq,
    /// PMINSB or VPMINSB (66 0F38 38): minimum of signed bytes.
    Pminsb,
    /// PMINSD or VPMINSD (66 0F38 39 W0): minimum of signed dwords.
    Pminsd,
    /// VPMINSQ (66 0F38 39 W1, EVEX only): minimum of signed qwords.
    Pminsq,
    /// PMINUW or VPMINUW (66 0F38 3A): minimum of unsigned words.
    Pminuw,
    /// PMINUD or VPMINUD (66 0F38 3B W0): minimum of unsigned dwords.
    Pminud,
    /// VPMINUQ (66 0F38 3B W1, EVEX only): minimum of unsigned qwords.
    Pminuq,
    /// PMAXSB or VPMAXSB (66 0F38 3C): maximum of signed bytes.
    Pmaxsb,
    /// PMAXSD or VPMAXSD (66 0F38 3D W0): maximum of signed dwords.
    Pmaxsd,
    /// VPMAXSQ (66 0F38 3D W1, EVEX only): maximum of signed qwords.
    Pmaxsq,
    /// PMAXUW or VPMAXUW (66 0F38 3E): maximum of unsigned words.
    Pmaxuw,
    /// PMAXUD or VPMAXUD (66 0F38 3F W0): maximum of unsigned dwords.
    Pmaxud,
    /// VPMAXUQ (66 0F38 3F W1, EVEX only): maximum of unsigned qwords.
    Pmaxuq,
    /// PMULLD or VPMULLD (66 0F38 40 W0): multiply dwords and keep the low halves.
    Pmulld,
    /// VPMULLQ (66 0F38 40 W1, EVEX only): multiply qwords and keep the low halves.
    Pmullq,
    /// PHMINPOSUW or VPHMINPOSUW (66 0F38 41): the minimum unsigned word and its index.
    Phminposuw,
    /// VGETEXPPS (66 0F38 42 W0): exponents of single-precision values, as floating
    /// point.
    Getexpps,
    /// VGETEXPPD (66 0F38 42 W1): exponents of double-precision values, as floating
    /// point.
    Getexppd,
    /// VGETEXPSS (66 0F38 43 W0): scalar single-precision form of [`Simd38::Getexpps`].
    Getexpss,
    /// VGETEXPSD (66 0F38 43 W1): scalar double-precision form of [`Simd38::Getexppd`].
    Getexpsd,
    /// VPLZCNTD (66 0F38 44 W0): count the leading zero bits of each dword.
    Plzcntd,
    /// VPLZCNTQ (66 0F38 44 W1): count the leading zero bits of each qword.
    Plzcntq,
    /// VPSRLVD (66 0F38 45 W0): shift dwords right logically by per-element counts.
    Psrlvd,
    /// VPSRLVQ (66 0F38 45 W1): shift qwords right logically by per-element counts.
    Psrlvq,
    /// VPSRAVD (66 0F38 46 W0): shift dwords right arithmetically by per-element counts.
    Psravd,
    /// VPSRAVQ (66 0F38 46 W1): shift qwords right arithmetically by per-element counts.
    Psravq,
    /// VPSLLVD (66 0F38 47 W0): shift dwords left by per-element counts.
    Psllvd,
    /// VPSLLVQ (66 0F38 47 W1): shift qwords left by per-element counts.
    Psllvq,
    /// VRCP14PS (66 0F38 4C W0): approximate single-precision reciprocals
    /// (relative error below 2^-14).
    Rcp14ps,
    /// VRCP14PD (66 0F38 4C W1): approximate double-precision reciprocals.
    Rcp14pd,
    /// VRCP14SS (66 0F38 4D W0): scalar single-precision form of [`Simd38::Rcp14ps`].
    Rcp14ss,
    /// VRCP14SD (66 0F38 4D W1): scalar double-precision form of [`Simd38::Rcp14pd`].
    Rcp14sd,
    /// VRSQRT14PS (66 0F38 4E W0): approximate single-precision reciprocal square roots
    /// (relative error below 2^-14).
    Rsqrt14ps,
    /// VRSQRT14PD (66 0F38 4E W1): approximate double-precision reciprocal square roots.
    Rsqrt14pd,
    /// VRSQRT14SS (66 0F38 4F W0): scalar single-precision form of
    /// [`Simd38::Rsqrt14ps`].
    Rsqrt14ss,
    /// VRSQRT14SD (66 0F38 4F W1): scalar double-precision form of
    /// [`Simd38::Rsqrt14pd`].
    Rsqrt14sd,
    /// VPDPBUSD (66 0F38 50): unsigned bytes times signed bytes, summed into dword
    /// accumulators.
    Pdpbusd,
    /// VPDPBUSDS (66 0F38 51): as [`Simd38::Pdpbusd`] with signed saturation.
    Pdpbusds,
    /// VPDPWSSD (66 0F38 52): signed words times signed words, summed into dword
    /// accumulators.
    Pdpwssd,
    /// VPDPWSSDS (66 0F38 53): as [`Simd38::Pdpwssd`] with signed saturation.
    Pdpwssds,
    /// VDPBF16PS (F3 0F38 52): BF16 pair products summed into single-precision
    /// accumulators.
    Dpbf16ps,
    /// VDPPHPS (NP 0F38 52, EVEX only): FP16 pair products summed into single-precision
    /// accumulators.
    Dpphps,
    /// VPOPCNTB (66 0F38 54 W0): count the set bits of each byte.
    Popcntb,
    /// VPOPCNTW (66 0F38 54 W1): count the set bits of each word.
    Popcntw,
    /// VPOPCNTD (66 0F38 55 W0): count the set bits of each dword.
    Popcntd,
    /// VPOPCNTQ (66 0F38 55 W1): count the set bits of each qword.
    Popcntq,
    /// VPEXPANDB (66 0F38 62 W0): expand contiguous bytes into the mask-selected
    /// elements.
    Pexpandb,
    /// VPEXPANDW (66 0F38 62 W1): expand contiguous words into the mask-selected
    /// elements.
    Pexpandw,
    /// VPCOMPRESSB (66 0F38 63 W0): pack the mask-selected bytes contiguously.
    Pcompressb,
    /// VPCOMPRESSW (66 0F38 63 W1): pack the mask-selected words contiguously.
    Pcompressw,
    /// VPBLENDMD (66 0F38 64 W0): blend dwords by the writemask.
    Pblendmd,
    /// VPBLENDMQ (66 0F38 64 W1): blend qwords by the writemask.
    Pblendmq,
    /// VBLENDMPS (66 0F38 65 W0): blend single-precision values by the writemask.
    Blendmps,
    /// VBLENDMPD (66 0F38 65 W1): blend double-precision values by the writemask.
    Blendmpd,
    /// VPBLENDMB (66 0F38 66 W0): blend bytes by the writemask.
    Pblendmb,
    /// VPBLENDMW (66 0F38 66 W1): blend words by the writemask.
    Pblendmw,
    /// VPSHLDVW (66 0F38 70 W1): concatenate word pairs and shift left by per-element
    /// counts.
    Pshldvw,
    /// VPSHLDVD (66 0F38 71 W0): concatenate dword pairs and shift left by per-element
    /// counts.
    Pshldvd,
    /// VPSHLDVQ (66 0F38 71 W1): concatenate qword pairs and shift left by per-element
    /// counts.
    Pshldvq,
    /// VPSHRDVW (66 0F38 72 W1): concatenate word pairs and shift right by per-element
    /// counts.
    Pshrdvw,
    /// VPSHRDVD (66 0F38 73 W0): concatenate dword pairs and shift right by per-element
    /// counts.
    Pshrdvd,
    /// VPSHRDVQ (66 0F38 73 W1): concatenate qword pairs and shift right by per-element
    /// counts.
    Pshrdvq,
    /// VCVTNEPS2BF16 (F3 0F38 72): convert single-precision values to BF16.
    Cvtneps2bf16,
    /// VCVTNE2PS2BF16 (F2 0F38 72): convert two single-precision sources to one BF16
    /// vector.
    Cvtne2ps2bf16,
    /// VPERMI2B (66 0F38 75 W0): select bytes from two tables, overwriting the index
    /// operand.
    Permi2b,
    /// VPERMI2W (66 0F38 75 W1): select words from two tables, overwriting the index
    /// operand.
    Permi2w,
    /// VPERMI2D (66 0F38 76 W0): select dwords from two tables, overwriting the index
    /// operand.
    Permi2d,
    /// VPERMI2Q (66 0F38 76 W1): select qwords from two tables, overwriting the index
    /// operand.
    Permi2q,
    /// VPERMI2PS (66 0F38 77 W0): select single-precision values from two tables,
    /// overwriting the index operand.
    Permi2ps,
    /// VPERMI2PD (66 0F38 77 W1): select double-precision values from two tables,
    /// overwriting the index operand.
    Permi2pd,
    /// VPERMT2B (66 0F38 7D W0): select bytes from two tables, overwriting the first
    /// table.
    Permt2b,
    /// VPERMT2W (66 0F38 7D W1): select words from two tables, overwriting the first
    /// table.
    Permt2w,
    /// VPERMT2D (66 0F38 7E W0): select dwords from two tables, overwriting the first
    /// table.
    Permt2d,
    /// VPERMT2Q (66 0F38 7E W1): select qwords from two tables, overwriting the first
    /// table.
    Permt2q,
    /// VPERMT2PS (66 0F38 7F W0): select single-precision values from two tables,
    /// overwriting the first table.
    Permt2ps,
    /// VPERMT2PD (66 0F38 7F W1): select double-precision values from two tables,
    /// overwriting the first table.
    Permt2pd,
    /// VPMULTISHIFTQB (66 0F38 83 W1): select unaligned bytes from each qword by
    /// per-byte bit offsets.
    Pmultishiftqb,
    /// VEXPANDPS (66 0F38 88 W0): expand contiguous single-precision values into the
    /// mask-selected elements.
    Expandps,
    /// VEXPANDPD (66 0F38 88 W1): expand contiguous double-precision values into the
    /// mask-selected elements.
    Expandpd,
    /// VPEXPANDD (66 0F38 89 W0): expand contiguous dwords into the mask-selected
    /// elements.
    Pexpandd,
    /// VPEXPANDQ (66 0F38 89 W1): expand contiguous qwords into the mask-selected
    /// elements.
    Pexpandq,
    /// VCOMPRESSPS (66 0F38 8A W0): pack the mask-selected single-precision values
    /// contiguously.
    Compressps,
    /// VCOMPRESSPD (66 0F38 8A W1): pack the mask-selected double-precision values
    /// contiguously.
    Compresspd,
    /// VPCOMPRESSD (66 0F38 8B W0): pack the mask-selected dwords contiguously.
    Pcompressd,
    /// VPCOMPRESSQ (66 0F38 8B W1): pack the mask-selected qwords contiguously.
    Pcompressq,
    /// VPERMB (66 0F38 8D W0): permute bytes across the vector by variable indexes.
    Permb,
    /// VPERMW (66 0F38 8D W1): permute words across the vector by variable indexes.
    Permw,
    /// VPSHUFBITQMB (66 0F38 8F): select bits of each qword into a mask register.
    Pshufbitqmb,
    /// VPMADD52LUQ (66 0F38 B4 W1): multiply 52-bit unsigned integers and add the low
    /// 52 bits of each product to a qword.
    Pmadd52luq,
    /// VPMADD52HUQ (66 0F38 B5 W1): multiply 52-bit unsigned integers and add the high
    /// 52 bits of each product to a qword.
    Pmadd52huq,
    /// VPCONFLICTD (66 0F38 C4 W0): for each dword, a bit mask of the earlier elements
    /// equal to it.
    Pconflictd,
    /// VPCONFLICTQ (66 0F38 C4 W1): for each qword, a bit mask of the earlier elements
    /// equal to it.
    Pconflictq,
    /// VBROADCASTSS (66 0F38 18): broadcast one single-precision value.
    Broadcastss,
    /// VBROADCASTSD (66 0F38 19, W1 under EVEX): broadcast one double-precision value.
    Broadcastsd,
    /// VBROADCASTF128 (66 0F38 1A, not EVEX): broadcast 128 bits of floating-point data.
    Broadcastf128,
    /// VBROADCASTI128 (66 0F38 5A, not EVEX): broadcast 128 bits of integer data.
    Broadcasti128,
    /// VBROADCASTF32X2 (66 0F38 19 W0, EVEX only): broadcast two single-precision values.
    Broadcastf32x2,
    /// VBROADCASTF32X4 (66 0F38 1A W0, EVEX only): broadcast four single-precision
    /// values.
    Broadcastf32x4,
    /// VBROADCASTF32X8 (66 0F38 1B W0): broadcast eight single-precision values.
    Broadcastf32x8,
    /// VBROADCASTF64X2 (66 0F38 1A W1, EVEX only): broadcast two double-precision values.
    Broadcastf64x2,
    /// VBROADCASTF64X4 (66 0F38 1B W1): broadcast four double-precision values.
    Broadcastf64x4,
    /// VBROADCASTI32X2 (66 0F38 59 W0, EVEX only): broadcast two dwords.
    Broadcasti32x2,
    /// VBROADCASTI32X4 (66 0F38 5A W0, EVEX only): broadcast four dwords.
    Broadcasti32x4,
    /// VBROADCASTI32X8 (66 0F38 5B W0): broadcast eight dwords.
    Broadcasti32x8,
    /// VBROADCASTI64X2 (66 0F38 5A W1, EVEX only): broadcast two qwords.
    Broadcasti64x2,
    /// VBROADCASTI64X4 (66 0F38 5B W1): broadcast four qwords.
    Broadcasti64x4,
    /// VPBROADCASTB (66 0F38 78, or 7A for a general-purpose register source):
    /// broadcast one byte.
    Pbroadcastb,
    /// VPBROADCASTW (66 0F38 79, or 7B for a general-purpose register source):
    /// broadcast one word.
    Pbroadcastw,
    /// VPBROADCASTD (66 0F38 58, or 7C for a general-purpose register source):
    /// broadcast one dword.
    Pbroadcastd,
    /// VPBROADCASTQ (66 0F38 59, or 7C for a general-purpose register source; W1
    /// under EVEX): broadcast one qword.
    Pbroadcastq,
    /// VMASKMOVPS (66 0F38 2C load or 2E store, not EVEX): masked single-precision move.
    /// A memory first operand selects the store.
    Maskmovps,
    /// VMASKMOVPD (66 0F38 2D load or 2F store, not EVEX): masked double-precision move.
    /// A memory first operand selects the store.
    Maskmovpd,
    /// VPMASKMOVD (66 0F38 8C load or 8E store, W0): masked dword move. A memory first
    /// operand selects the store.
    Pmaskmovd,
    /// VPMASKMOVQ (66 0F38 8C load or 8E store, W1): masked qword move. A memory first
    /// operand selects the store.
    Pmaskmovq,
}
impl Simd38 {
    /// Assemble in Intel operand order. The vector length in bits denotes the
    /// wide side of a conversion or gather, including the index vector.
    /// VEX gathers take a vector mask as operand 3. Use `Evex38` for
    /// gathers with a k-register mask and for EVEX AES and GFNI forms.
    pub fn build(
        self,
        p: Profile,
        encoding: VectorEncoding,
        bits: u16,
        ops: &[Operand<'_>],
    ) -> Result<Instruction<'static>> {
        use Simd38::*;
        if !matches!(bits, 128 | 256 | 512) {
            return Err(Error::Operand);
        }
        let (map, ev, mods) = match encoding {
            VectorEncoding::Legacy => (map38::SSE, false, 0),
            VectorEncoding::Vex => (map38::VEX, false, 0),
            VectorEncoding::Evex(opt) => (map38::VEX, true, opt.modifiers()?),
        };
        let gpr = matches!(ops.get(1),Some(&Operand::Reg(id)) if Register::from_id(id)?.bits()<=64);
        let store = matches!(ops.first(), Some(Operand::Mem(_)));
        // A single mnemonic can have different encodings for a GPR and an
        // XMM/memory input, and the same byte can mean a different instruction
        // in another prefix family. Never silently reinterpret these cases.
        let vex = encoding == VectorEncoding::Vex;
        let (b, w, pp) = match self {
            Sha1nexte if encoding == VectorEncoding::Legacy => (0xc8, false, 0),
            Sha1msg1 if encoding == VectorEncoding::Legacy => (0xc9, false, 0),
            Sha1msg2 if encoding == VectorEncoding::Legacy => (0xca, false, 0),
            Sha256rnds2 if encoding == VectorEncoding::Legacy => (0xcb, false, 0),
            Sha256msg1 if encoding == VectorEncoding::Legacy => (0xcc, false, 0),
            Sha256msg2 if encoding == VectorEncoding::Legacy => (0xcd, false, 0),
            Sha512rnds2 if vex => (0xcb, false, 3),
            Sha512msg1 if vex => (0xcc, false, 3),
            Sha512msg2 if vex => (0xcd, false, 3),
            Gf2p8mulb if !ev => (0xcf, false, 1),
            Aesimc if !ev => (0xdb, false, 1),
            Aesenc if !ev => (0xdc, false, 1),
            Aesenclast if !ev => (0xdd, false, 1),
            Aesdec if !ev => (0xde, false, 1),
            Aesdeclast if !ev => (0xdf, false, 1),
            Sm3msg1 if vex => (0xda, false, 0),
            Sm3msg2 if vex => (0xda, false, 1),
            Sm4key4 if vex || ev => (0xda, false, 2),
            Sm4rnds4 if vex || ev => (0xda, false, 3),
            Pdpbuud | Pdpbuuds if vex || ev => {
                (if self == Pdpbuud { 0x50 } else { 0x51 }, false, 0)
            }
            Pdpbsud | Pdpbsuds if vex || ev => {
                (if self == Pdpbsud { 0x50 } else { 0x51 }, false, 2)
            }
            Pdpbssd | Pdpbssds if vex || ev => {
                (if self == Pdpbssd { 0x50 } else { 0x51 }, false, 3)
            }
            Pdpwuud | Pdpwuuds if vex || ev => {
                (if self == Pdpwuud { 0xd2 } else { 0xd3 }, false, 0)
            }
            Pdpwusd | Pdpwusds if vex || ev => {
                (if self == Pdpwusd { 0xd2 } else { 0xd3 }, false, 1)
            }
            Pdpwsud | Pdpwsuds if vex || ev => {
                (if self == Pdpwsud { 0xd2 } else { 0xd3 }, false, 2)
            }
            Cvtneoph2ps if vex => (0xb0, false, 0),
            Cvtneeph2ps if vex => (0xb0, false, 1),
            Cvtneebf162ps if vex => (0xb0, false, 2),
            Cvtneobf162ps if vex => (0xb0, false, 3),
            Bcstnesh2ps if vex => (0xb1, false, 1),
            Bcstnebf162ps if vex => (0xb1, false, 2),
            Pgatherdd | Pgatherdq if vex => (0x90, self == Pgatherdq, 1),
            Pgatherqd | Pgatherqq if vex => (0x91, self == Pgatherqq, 1),
            Gatherdps | Gatherdpd if vex => (0x92, self == Gatherdpd, 1),
            Gatherqps | Gatherqpd if vex => (0x93, self == Gatherqpd, 1),
            Pblendvb if map == map38::SSE => (0x10, false, 1),
            Blendvps if map == map38::SSE => (0x14, false, 1),
            Blendvpd if map == map38::SSE => (0x15, false, 1),
            Prorvd | Prolvd if map == map38::SSE => return Err(Error::Operand),
            Pshufb => (0x00, false, 1),
            Phaddw => (0x01, false, 1),
            Phaddd => (0x02, false, 1),
            Phaddsw => (0x03, false, 1),
            Pmaddubsw => (0x04, false, 1),
            Phsubw => (0x05, false, 1),
            Phsubd => (0x06, false, 1),
            Phsubsw => (0x07, false, 1),
            Psignb => (0x08, false, 1),
            Psignw => (0x09, false, 1),
            Psignd => (0x0a, false, 1),
            Pmulhrsw => (0x0b, false, 1),
            Permilps => (0x0c, false, 1),
            Permilpd => (0x0d, ev, 1),
            Testps => (0x0e, false, 1),
            Testpd => (0x0f, false, 1),
            Psrlvw => (0x10, true, 1),
            Psravw => (0x11, true, 1),
            Psllvw => (0x12, true, 1),
            Cvtph2ps => (0x13, false, 1),
            Prorvd | Prorvq => (0x14, self == Prorvq, 1),
            Prolvd | Prolvq => (0x15, self == Prolvq, 1),
            Permps | Permpd => (0x16, self == Permpd, 1),
            Ptest => (0x17, false, 1),
            Broadcastss => (0x18, false, 1),
            Broadcastsd => (0x19, ev, 1),
            Broadcastf32x2 if ev => (0x19, false, 1),
            Broadcastf128 if !ev => (0x1a, false, 1),
            Broadcasti128 if !ev => (0x5a, false, 1),
            Broadcastf32x4 | Broadcastf64x2 if ev => (0x1a, self == Broadcastf64x2, 1),
            Broadcastf32x8 | Broadcastf64x4 => (0x1b, self == Broadcastf64x4, 1),
            Pabsb => (0x1c, false, 1),
            Pabsw => (0x1d, false, 1),
            Pabsd => (0x1e, false, 1),
            Pabsq => (0x1f, true, 1),
            Pmovsx(pair) => (0x20 + pair as u8, false, 1),
            Pmovzx(pair) => (0x30 + pair as u8, false, 1),
            Pmovus(pair) => (0x10 + pair as u8, false, 2),
            Pmovs(pair) => (0x20 + pair as u8, false, 2),
            Pmov(pair) => (0x30 + pair as u8, false, 2),
            Ptestmb | Ptestmw => (0x26, self == Ptestmw, 1),
            Ptestmd | Ptestmq => (0x27, self == Ptestmq, 1),
            Ptestnmb | Ptestnmw => (0x26, self == Ptestnmw, 2),
            Ptestnmd | Ptestnmq => (0x27, self == Ptestnmq, 2),
            Pmuldq => (0x28, ev, 1),
            Pcmpeqq => (0x29, ev, 1),
            Movntdqa => (0x2a, false, 1),
            Packusdw => (0x2b, false, 1),
            Scalefps | Scalefpd if ev => (0x2c, self == Scalefpd, 1),
            Scalefss | Scalefsd if ev => (0x2d, self == Scalefsd, 1),
            Maskmovps if !ev => (if store { 0x2e } else { 0x2c }, false, 1),
            Maskmovpd if !ev => (if store { 0x2f } else { 0x2d }, false, 1),
            Pmovm2b | Pmovm2w => (0x28, self == Pmovm2w, 2),
            Pmovm2d | Pmovm2q => (0x38, self == Pmovm2q, 2),
            Pmovb2m | Pmovw2m => (0x29, self == Pmovw2m, 2),
            Pmovd2m | Pmovq2m => (0x39, self == Pmovq2m, 2),
            Pbroadcastmb2q => (0x2a, true, 2),
            Pbroadcastmw2d => (0x3a, false, 2),
            Permd | Permq => (0x36, self == Permq, 1),
            Pcmpgtq => (0x37, ev, 1),
            Pminsb => (0x38, false, 1),
            Pminsd | Pminsq if ev || self == Pminsd => (0x39, self == Pminsq, 1),
            Pminuw => (0x3a, false, 1),
            Pminud | Pminuq if ev || self == Pminud => (0x3b, self == Pminuq, 1),
            Pmaxsb => (0x3c, false, 1),
            Pmaxsd | Pmaxsq if ev || self == Pmaxsd => (0x3d, self == Pmaxsq, 1),
            Pmaxuw => (0x3e, false, 1),
            Pmaxud | Pmaxuq if ev || self == Pmaxud => (0x3f, self == Pmaxuq, 1),
            Pmulld | Pmullq if ev || self == Pmulld => (0x40, self == Pmullq, 1),
            Phminposuw => (0x41, false, 1),
            Getexpps | Getexppd => (0x42, self == Getexppd, 1),
            Getexpss | Getexpsd => (0x43, self == Getexpsd, 1),
            Plzcntd | Plzcntq => (0x44, self == Plzcntq, 1),
            Psrlvd | Psrlvq => (0x45, self == Psrlvq, 1),
            Psravd | Psravq => (0x46, self == Psravq, 1),
            Psllvd | Psllvq => (0x47, self == Psllvq, 1),
            Rcp14ps | Rcp14pd => (0x4c, self == Rcp14pd, 1),
            Rcp14ss | Rcp14sd => (0x4d, self == Rcp14sd, 1),
            Rsqrt14ps | Rsqrt14pd => (0x4e, self == Rsqrt14pd, 1),
            Rsqrt14ss | Rsqrt14sd => (0x4f, self == Rsqrt14sd, 1),
            Pdpbusd => (0x50, false, 1),
            Pdpbusds => (0x51, false, 1),
            Pdpwssd => (0x52, false, 1),
            Pdpwssds => (0x53, false, 1),
            Dpbf16ps => (0x52, false, 2),
            Dpphps if ev => (0x52, false, 0),
            Popcntb | Popcntw => (0x54, self == Popcntw, 1),
            Popcntd | Popcntq => (0x55, self == Popcntq, 1),
            Pbroadcastb => (if gpr { 0x7a } else { 0x78 }, false, 1),
            Pbroadcastw => (if gpr { 0x7b } else { 0x79 }, false, 1),
            Pbroadcastd => (if gpr { 0x7c } else { 0x58 }, false, 1),
            Pbroadcastq => (if gpr { 0x7c } else { 0x59 }, ev, 1),
            Broadcasti32x2 if ev => (0x59, false, 1),
            Broadcasti32x4 | Broadcasti64x2 if ev => (0x5a, self == Broadcasti64x2, 1),
            Broadcasti32x8 | Broadcasti64x4 => (0x5b, self == Broadcasti64x4, 1),
            Pexpandb | Pexpandw => (0x62, self == Pexpandw, 1),
            Pcompressb | Pcompressw => (0x63, self == Pcompressw, 1),
            Pblendmd | Pblendmq => (0x64, self == Pblendmq, 1),
            Blendmps | Blendmpd => (0x65, self == Blendmpd, 1),
            Pblendmb | Pblendmw => (0x66, self == Pblendmw, 1),
            Pshldvw => (0x70, true, 1),
            Pshldvd | Pshldvq => (0x71, self == Pshldvq, 1),
            Pshrdvw => (0x72, true, 1),
            Pshrdvd | Pshrdvq => (0x73, self == Pshrdvq, 1),
            Cvtneps2bf16 => (0x72, false, 2),
            Cvtne2ps2bf16 => (0x72, false, 3),
            Permi2b | Permi2w => (0x75, self == Permi2w, 1),
            Permi2d | Permi2q => (0x76, self == Permi2q, 1),
            Permi2ps | Permi2pd => (0x77, self == Permi2pd, 1),
            Permt2b | Permt2w => (0x7d, self == Permt2w, 1),
            Permt2d | Permt2q => (0x7e, self == Permt2q, 1),
            Permt2ps | Permt2pd => (0x7f, self == Permt2pd, 1),
            Pmultishiftqb => (0x83, true, 1),
            Expandps | Expandpd => (0x88, self == Expandpd, 1),
            Pexpandd | Pexpandq => (0x89, self == Pexpandq, 1),
            Compressps | Compresspd => (0x8a, self == Compresspd, 1),
            Pcompressd | Pcompressq => (0x8b, self == Pcompressq, 1),
            Pmaskmovd | Pmaskmovq => (if store { 0x8e } else { 0x8c }, self == Pmaskmovq, 1),
            Permb | Permw => (0x8d, self == Permw, 1),
            Pshufbitqmb => (0x8f, false, 1),
            Pmadd52luq => (0xb4, true, 1),
            Pmadd52huq => (0xb5, true, 1),
            Pconflictd | Pconflictq => (0xc4, self == Pconflictq, 1),
            _ => return Err(Error::Operand),
        };
        construct::make(
            p,
            map | u16::from(b),
            map38::group(b, pp, w, ev),
            (bits / 8) as u8,
            mods,
            ops,
        )
    }
}
