//! Typed AVX-512 FP16 operations on EVEX maps 5 and 6.
use super::*;

/// Packed, scalar and complex FP16 operations. The two forms of FMA accept
/// an explicit operand order, matching the corresponding FMA3 constructors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fp16 {
    Movsh,
    Movw,
    Cvtss2sh,
    Cvtps2phx,
    Cvtsi2sh,
    Cvttsh2si,
    Cvtsh2si,
    Ucomish,
    Comish,
    Sqrtph,
    Sqrtsh,
    Addph,
    Addsh,
    Mulph,
    Mulsh,
    Subph,
    Subsh,
    Minph,
    Minsh,
    Divph,
    Divsh,
    Maxph,
    Maxsh,
    Cvtph2pd,
    Cvtpd2ph,
    Cvtsh2sd,
    Cvtsd2sh,
    Cvtdq2ph,
    Cvtqq2ph,
    Cvtph2dq,
    Cvttph2dq,
    Cvttph2udq,
    Cvttph2uqq,
    Cvttsh2usi,
    Cvtph2udq,
    Cvtph2uqq,
    Cvtsh2usi,
    Cvttph2qq,
    Cvtudq2ph,
    Cvtuqq2ph,
    Cvtph2qq,
    Cvtusi2sh,
    Cvttph2uw,
    Cvttph2w,
    Cvtph2uw,
    Cvtph2w,
    Cvtw2ph,
    Cvtuw2ph,
    Cvtph2psx,
    Cvtsh2ss,
    Scalefph,
    Scalefsh,
    Getexpph,
    Getexpsh,
    Rcpph,
    Rcpsh,
    Rsqrtph,
    Rsqrtsh,
    Fmaddcph,
    Fcmaddcph,
    Fmaddcsh,
    Fcmaddcsh,
    Fmulcph,
    Fcmulcph,
    Fmulcsh,
    Fcmulcsh,
    FmaPh(FmaOp, FmaOrder),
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
