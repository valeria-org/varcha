//! Typed AVX-512 FP16 operations on EVEX maps 5 and 6.
use super::*;

/// Packed, scalar and complex FP16 operations. The two forms of FMA accept
/// an explicit operand order, matching the corresponding FMA3 constructors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fp16 {
    /// VMOVSH (F3 map 5 10, or 11 for a memory destination): move a scalar FP16 value.
    Movsh,
    /// VMOVW (66 map 5 6E for an XMM destination, 7E otherwise): move a word between a
    /// general-purpose register or memory and an XMM register. A 64-bit register
    /// operand sets W1.
    Movw,
    /// VCVTSS2SH (NP map 5 1D): convert scalar single precision to FP16.
    Cvtss2sh,
    /// VCVTPS2PHX (66 map 5 1D): convert packed single precision to FP16.
    Cvtps2phx,
    /// VCVTSI2SH (F3 map 5 2A): convert a signed integer to scalar FP16. A 64-bit
    /// source sets W1.
    Cvtsi2sh,
    /// VCVTTSH2SI (F3 map 5 2C): convert scalar FP16 to a signed integer with
    /// truncation. A 64-bit destination sets W1.
    Cvttsh2si,
    /// VCVTSH2SI (F3 map 5 2D): convert scalar FP16 to a signed integer. A 64-bit
    /// destination sets W1.
    Cvtsh2si,
    /// VUCOMISH (NP map 5 2E): unordered scalar FP16 compare that sets ZF, PF and CF.
    Ucomish,
    /// VCOMISH (NP map 5 2F): ordered scalar FP16 compare that sets ZF, PF and CF.
    Comish,
    /// VSQRTPH (NP map 5 51): packed FP16 square root.
    Sqrtph,
    /// VSQRTSH (F3 map 5 51): scalar FP16 square root.
    Sqrtsh,
    /// VADDPH (NP map 5 58): add packed FP16 values.
    Addph,
    /// VADDSH (F3 map 5 58): add scalar FP16 values.
    Addsh,
    /// VMULPH (NP map 5 59): multiply packed FP16 values.
    Mulph,
    /// VMULSH (F3 map 5 59): multiply scalar FP16 values.
    Mulsh,
    /// VSUBPH (NP map 5 5C): subtract packed FP16 values.
    Subph,
    /// VSUBSH (F3 map 5 5C): subtract scalar FP16 values.
    Subsh,
    /// VMINPH (NP map 5 5D): minimum of packed FP16 values.
    Minph,
    /// VMINSH (F3 map 5 5D): minimum of scalar FP16 values.
    Minsh,
    /// VDIVPH (NP map 5 5E): divide packed FP16 values.
    Divph,
    /// VDIVSH (F3 map 5 5E): divide scalar FP16 values.
    Divsh,
    /// VMAXPH (NP map 5 5F): maximum of packed FP16 values.
    Maxph,
    /// VMAXSH (F3 map 5 5F): maximum of scalar FP16 values.
    Maxsh,
    /// VCVTPH2PD (NP map 5 5A): convert packed FP16 to double precision.
    Cvtph2pd,
    /// VCVTPD2PH (66 map 5 5A W1): convert packed double precision to FP16.
    Cvtpd2ph,
    /// VCVTSH2SD (F3 map 5 5A): convert scalar FP16 to double precision.
    Cvtsh2sd,
    /// VCVTSD2SH (F2 map 5 5A W1): convert scalar double precision to FP16.
    Cvtsd2sh,
    /// VCVTDQ2PH (NP map 5 5B): convert packed signed dwords to FP16.
    Cvtdq2ph,
    /// VCVTQQ2PH (NP map 5 5B W1): convert packed signed qwords to FP16.
    Cvtqq2ph,
    /// VCVTPH2DQ (66 map 5 5B): convert packed FP16 to signed dwords.
    Cvtph2dq,
    /// VCVTTPH2DQ (F3 map 5 5B): convert packed FP16 to signed dwords with truncation.
    Cvttph2dq,
    /// VCVTTPH2UDQ (NP map 5 78): convert packed FP16 to unsigned dwords with
    /// truncation.
    Cvttph2udq,
    /// VCVTTPH2UQQ (66 map 5 78): convert packed FP16 to unsigned qwords with
    /// truncation.
    Cvttph2uqq,
    /// VCVTTSH2USI (F3 map 5 78): convert scalar FP16 to an unsigned integer with
    /// truncation. A 64-bit destination sets W1.
    Cvttsh2usi,
    /// VCVTPH2UDQ (NP map 5 79): convert packed FP16 to unsigned dwords.
    Cvtph2udq,
    /// VCVTPH2UQQ (66 map 5 79): convert packed FP16 to unsigned qwords.
    Cvtph2uqq,
    /// VCVTSH2USI (F3 map 5 79): convert scalar FP16 to an unsigned integer. A 64-bit
    /// destination sets W1.
    Cvtsh2usi,
    /// VCVTTPH2QQ (66 map 5 7A): convert packed FP16 to signed qwords with truncation.
    Cvttph2qq,
    /// VCVTUDQ2PH (F2 map 5 7A): convert packed unsigned dwords to FP16.
    Cvtudq2ph,
    /// VCVTUQQ2PH (F2 map 5 7A W1): convert packed unsigned qwords to FP16.
    Cvtuqq2ph,
    /// VCVTPH2QQ (66 map 5 7B): convert packed FP16 to signed qwords.
    Cvtph2qq,
    /// VCVTUSI2SH (F3 map 5 7B): convert an unsigned integer to scalar FP16. A 64-bit
    /// source sets W1.
    Cvtusi2sh,
    /// VCVTTPH2UW (NP map 5 7C): convert packed FP16 to unsigned words with truncation.
    Cvttph2uw,
    /// VCVTTPH2W (66 map 5 7C): convert packed FP16 to signed words with truncation.
    Cvttph2w,
    /// VCVTPH2UW (NP map 5 7D): convert packed FP16 to unsigned words.
    Cvtph2uw,
    /// VCVTPH2W (66 map 5 7D): convert packed FP16 to signed words.
    Cvtph2w,
    /// VCVTW2PH (F3 map 5 7D): convert packed signed words to FP16.
    Cvtw2ph,
    /// VCVTUW2PH (F2 map 5 7D): convert packed unsigned words to FP16.
    Cvtuw2ph,
    /// VCVTPH2PSX (66 map 6 13): convert packed FP16 to single precision.
    Cvtph2psx,
    /// VCVTSH2SS (NP map 6 13): convert scalar FP16 to single precision.
    Cvtsh2ss,
    /// VSCALEFPH (66 map 6 2C): scale packed FP16 values by powers of two from the
    /// second source.
    Scalefph,
    /// VSCALEFSH (66 map 6 2D): scalar form of [`Fp16::Scalefph`].
    Scalefsh,
    /// VGETEXPPH (66 map 6 42): exponents of packed FP16 values, as FP16.
    Getexpph,
    /// VGETEXPSH (66 map 6 43): scalar form of [`Fp16::Getexpph`].
    Getexpsh,
    /// VRCPPH (66 map 6 4C): approximate reciprocals of packed FP16 values.
    Rcpph,
    /// VRCPSH (66 map 6 4D): approximate reciprocal of a scalar FP16 value.
    Rcpsh,
    /// VRSQRTPH (66 map 6 4E): approximate reciprocal square roots of packed FP16
    /// values.
    Rsqrtph,
    /// VRSQRTSH (66 map 6 4F): approximate reciprocal square root of a scalar FP16
    /// value.
    Rsqrtsh,
    /// VFMADDCPH (F3 map 6 56): complex multiply-add of packed FP16 pairs.
    Fmaddcph,
    /// VFCMADDCPH (F2 map 6 56): complex conjugate multiply-add of packed FP16 pairs.
    Fcmaddcph,
    /// VFMADDCSH (F3 map 6 57): complex multiply-add of the low FP16 pair.
    Fmaddcsh,
    /// VFCMADDCSH (F2 map 6 57): complex conjugate multiply-add of the low FP16 pair.
    Fcmaddcsh,
    /// VFMULCPH (F3 map 6 D6): complex multiply of packed FP16 pairs.
    Fmulcph,
    /// VFCMULCPH (F2 map 6 D6): complex conjugate multiply of packed FP16 pairs.
    Fcmulcph,
    /// VFMULCSH (F3 map 6 D7): complex multiply of the low FP16 pair.
    Fmulcsh,
    /// VFCMULCSH (F2 map 6 D7): complex conjugate multiply of the low FP16 pair.
    Fcmulcsh,
    /// Packed FP16 fused multiply-add such as VFMADD231PH (66 map 6, at the FMA3
    /// opcode bytes of [`crate::Fma`]).
    FmaPh(FmaOp, FmaOrder),
    /// Scalar FP16 fused multiply-add such as VFMADD231SH (66 map 6, at the FMA3
    /// opcode bytes of [`crate::Fma`]). [`FmaOp::AddSub`] and [`FmaOp::SubAdd`]
    /// return `Error::Operand`.
    FmaSh(FmaOp, FmaOrder),
}

impl Fp16 {
    /// Use Intel operand order. Width in bits is the wider vector width
    /// for conversions and 128 for scalar operations. MOVSH chooses opcode
    /// 11 for memory stores and 10 otherwise. For an alternate register
    /// encoding or a W1 memory MOVW, use exact or from_code.
    pub fn build(
        self,
        p: Profile,
        bits: u16,
        ops: &[Operand<'_>],
        options: EvexOptions,
    ) -> Result<Instruction<'static>> {
        use Fp16::*;
        if !matches!(bits, 128 | 256 | 512) {
            return Err(Error::Operand);
        }
        let width = |index: usize| match ops.get(index) {
            Some(&Operand::Reg(id)) => Register::from_id(id).map(Register::bits),
            Some(Operand::Mem(m)) => Ok(m.width),
            _ => Err(Error::Operand),
        };
        let wide = |index| width(index).map(|w| u8::from(w == 64) << 2);
        let (op, g) = match self {
            Movsh => match ops {
                [Operand::Mem(_), _] => (0xe11, 10),
                [_, Operand::Mem(_)] => (0xe10, 10),
                _ => (0xe10, 2),
            },
            Movw if width(0)? == 128 => (0xe6e, 1 | wide(1)?),
            Movw => (0xe7e, 1 | wide(0)?),
            Cvtss2sh => (0xe1d, 0),
            Cvtps2phx => (0xe1d, 1),
            Cvtsi2sh => (0xe2a, 2 | wide(2)?),
            Cvttsh2si => (0xe2c, 2 | wide(0)?),
            Cvtsh2si => (0xe2d, 2 | wide(0)?),
            Ucomish => (0xe2e, 0),
            Comish => (0xe2f, 0),
            Sqrtph | Sqrtsh => (0xe51, 2 * u8::from(self == Sqrtsh)),
            Addph | Addsh => (0xe58, 2 * u8::from(self == Addsh)),
            Mulph | Mulsh => (0xe59, 2 * u8::from(self == Mulsh)),
            Cvtph2pd => (0xe5a, 0),
            Cvtpd2ph => (0xe5a, 5),
            Cvtsh2sd => (0xe5a, 2),
            Cvtsd2sh => (0xe5a, 7),
            Cvtdq2ph => (0xe5b, 0),
            Cvtqq2ph => (0xe5b, 4),
            Cvtph2dq => (0xe5b, 1),
            Cvttph2dq => (0xe5b, 2),
            Subph | Subsh => (0xe5c, 2 * u8::from(self == Subsh)),
            Minph | Minsh => (0xe5d, 2 * u8::from(self == Minsh)),
            Divph | Divsh => (0xe5e, 2 * u8::from(self == Divsh)),
            Maxph | Maxsh => (0xe5f, 2 * u8::from(self == Maxsh)),
            Cvttph2udq => (0xe78, 0),
            Cvttph2uqq => (0xe78, 1),
            Cvttsh2usi => (0xe78, 2 | wide(0)?),
            Cvtph2udq => (0xe79, 0),
            Cvtph2uqq => (0xe79, 1),
            Cvtsh2usi => (0xe79, 2 | wide(0)?),
            Cvttph2qq => (0xe7a, 1),
            Cvtudq2ph => (0xe7a, 3),
            Cvtuqq2ph => (0xe7a, 7),
            Cvtph2qq => (0xe7b, 1),
            Cvtusi2sh => (0xe7b, 2 | wide(2)?),
            Cvttph2uw => (0xe7c, 0),
            Cvttph2w => (0xe7c, 1),
            Cvtph2uw => (0xe7d, 0),
            Cvtph2w => (0xe7d, 1),
            Cvtw2ph => (0xe7d, 2),
            Cvtuw2ph => (0xe7d, 3),
            Cvtsh2ss => (0xf13, 0),
            Cvtph2psx => (0xf13, 1),
            Scalefph => (0xf2c, 1),
            Scalefsh => (0xf2d, 1),
            Getexpph => (0xf42, 1),
            Getexpsh => (0xf43, 1),
            Rcpph => (0xf4c, 1),
            Rcpsh => (0xf4d, 1),
            Rsqrtph => (0xf4e, 1),
            Rsqrtsh => (0xf4f, 1),
            Fmaddcph | Fcmaddcph => (0xf56, 2 + u8::from(self == Fcmaddcph)),
            Fmaddcsh | Fcmaddcsh => (0xf57, 2 + u8::from(self == Fcmaddcsh)),
            Fmulcph | Fcmulcph => (0xfd6, 2 + u8::from(self == Fcmulcph)),
            Fmulcsh | Fcmulcsh => (0xfd7, 2 + u8::from(self == Fcmulcsh)),
            FmaPh(op, order) | FmaSh(op, order) => {
                let shape = if matches!(self, FmaSh(..)) {
                    FloatShape::Ss
                } else {
                    FloatShape::Ps
                };
                let (b, _) = Fma { op, order, shape }.fields()?;
                (map56::M6 | u16::from(b), 1)
            }
        };
        construct::make(p, op, g, (bits / 8) as u8, options.modifiers()?, ops)
    }
}
