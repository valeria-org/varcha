//! AVX10.2 BF16 arithmetic and classification. The maps share full-width
//! register and memory sources, word broadcasts and no embedded rounding.
//! Map 3A adds an imm8. Its mask-producing forms never merge the old k value.
use super::*;
use forms::{Form, Slot};

#[derive(Clone, Copy)]
enum Shape {
    Unary,
    Binary,
    Compare,
    Class,
}

const fn recipe(op: u16, group: u8) -> Option<(&'static str, Shape)> {
    use Shape::*;
    Some(match (op, group) {
        // EVEX.66.MAP5.W0
        (0xe2f, 1) => ("vcomisbf16", Unary),
        (0xe51, 1) => ("vsqrtbf16", Unary),
        (0xe58, 1) => ("vaddbf16", Binary),
        (0xe59, 1) => ("vmulbf16", Binary),
        (0xe5c, 1) => ("vsubbf16", Binary),
        (0xe5d, 1) => ("vminbf16", Binary),
        (0xe5e, 1) => ("vdivbf16", Binary),
        (0xe5f, 1) => ("vmaxbf16", Binary),
        // EVEX.NP.MAP6.W0
        (0xf2c, 0) => ("vscalefbf16", Binary),
        (0xf42, 0) => ("vgetexpbf16", Unary),
        (0xf4c, 0) => ("vrcpbf16", Unary),
        (0xf4e, 0) => ("vrsqrtbf16", Unary),
        (0xf98, 0) => ("vfmadd132bf16", Binary),
        (0xf9a, 0) => ("vfmsub132bf16", Binary),
        (0xf9c, 0) => ("vfnmadd132bf16", Binary),
        (0xf9e, 0) => ("vfnmsub132bf16", Binary),
        (0xfa8, 0) => ("vfmadd213bf16", Binary),
        (0xfaa, 0) => ("vfmsub213bf16", Binary),
        (0xfac, 0) => ("vfnmadd213bf16", Binary),
        (0xfae, 0) => ("vfnmsub213bf16", Binary),
        (0xfb8, 0) => ("vfmadd231bf16", Binary),
        (0xfba, 0) => ("vfmsub231bf16", Binary),
        (0xfbc, 0) => ("vfnmadd231bf16", Binary),
        (0xfbe, 0) => ("vfnmsub231bf16", Binary),
        // EVEX.F2.0F3A.W0
        (0xb08, 11) => ("vrndscalebf16", Unary),
        (0xb26, 11) => ("vgetmantbf16", Unary),
        (0xb56, 11) => ("vreducebf16", Unary),
        (0xb66, 11) => ("vfpclassbf16", Class),
        (0xbc2, 11) => ("vcmpbf16", Compare),
        _ => return None,
    })
}

pub(super) const fn contains(op: u16, group: u8) -> bool {
    recipe(op, group).is_some()
}

/// Called after the appropriate map has checked the encoded vector length.
pub(super) const fn form(op: u16, g: u8, size: u8) -> Option<Form> {
    use Slot::*;
    let Some((name, shape)) = recipe(op, g) else {
        return None;
    };
    let slots = match shape {
        Shape::Unary => [Reg(size), Rm(size), Empty],
        Shape::Binary => [Reg(size), VSource, Rm(size)],
        Shape::Compare => [Mask, VSource, Rm(size)],
        Shape::Class => [Mask, Rm(size), Empty],
    };
    Some(Form {
        op,
        g,
        size,
        name,
        slots,
        subop: 0,
    })
}

/// BF16 operations added in AVX10.2. The packed FMA operations accept the
/// three FMA3 operand orders. Alternating add/subtract has no BF16 form.
#[cfg(feature = "encode")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Bf16 {
    /// VADDBF16 (EVEX 66 map 5 58 W0): add packed BF16 values.
    Add,
    /// VSUBBF16 (EVEX 66 map 5 5C W0): subtract packed BF16 values.
    Sub,
    /// VMULBF16 (EVEX 66 map 5 59 W0): multiply packed BF16 values.
    Mul,
    /// VDIVBF16 (EVEX 66 map 5 5E W0): divide packed BF16 values.
    Div,
    /// VMAXBF16 (EVEX 66 map 5 5F W0): packed BF16 maximum.
    Max,
    /// VMINBF16 (EVEX 66 map 5 5D W0): packed BF16 minimum.
    Min,
    /// VSQRTBF16 (EVEX 66 map 5 51 W0): packed BF16 square root.
    Sqrt,
    /// VRCPBF16 (EVEX NP map 6 4C W0): approximate reciprocals of packed BF16
    /// values.
    Rcp,
    /// VRSQRTBF16 (EVEX NP map 6 4E W0): approximate reciprocal square roots of
    /// packed BF16 values.
    Rsqrt,
    /// VSCALEFBF16 (EVEX NP map 6 2C W0): scale packed BF16 values by powers of two
    /// from the second source.
    Scalef,
    /// VGETEXPBF16 (EVEX NP map 6 42 W0): extract the exponents of packed BF16
    /// values as BF16.
    Getexp,
    /// VGETMANTBF16 (EVEX F2 0F3A 26 W0): extract normalized mantissas of packed
    /// BF16 values, controlled by the immediate.
    Getmant,
    /// VREDUCEBF16 (EVEX F2 0F3A 56 W0): reduction transformation of packed BF16
    /// values, controlled by the immediate.
    Reduce,
    /// VRNDSCALEBF16 (EVEX F2 0F3A 08 W0): round packed BF16 values to the number of
    /// fraction bits given by the immediate.
    Rndscale,
    /// VFMADD, VFMSUB, VFNMADD and VFNMSUB with suffix 132, 213 or 231 and BF16
    /// (EVEX NP map 6 98–BE W0): fused multiply-add with the given operation and
    /// operand order. `FmaOp::AddSub` and `FmaOp::SubAdd` have no BF16 form.
    Fma(FmaOp, FmaOrder),
    /// VCMPBF16 (EVEX F2 0F3A C2 W0): compare packed BF16 values with the predicate
    /// in the immediate, writing a mask register.
    Compare,
    /// VFPCLASSBF16 (EVEX F2 0F3A 66 W0): test packed BF16 values for the classes
    /// selected by the immediate, writing a mask register.
    Class,
    /// VCOMISBF16 (EVEX 66 map 5 2F W0): compare the low BF16 values and set ZF, PF
    /// and CF. Width 128 only.
    Comis,
}

#[cfg(feature = "encode")]
impl Bf16 {
    /// Pass Intel-order operands and a width of 128, 256 or 512 bits.
    /// Comis requires 128. Compare and Class write a k register. Compare,
    /// Class, Getmant, Reduce and Rndscale take a final immediate byte.
    pub fn build(
        self,
        p: Profile,
        bits: u16,
        ops: &[Operand<'_>],
        options: EvexOptions,
    ) -> Result<Instruction<'static>> {
        use Bf16::*;
        if !matches!(bits, 128 | 256 | 512) {
            return Err(Error::Operand);
        }
        let (op, group) = match self {
            Add => (0xe58, 1),
            Sub => (0xe5c, 1),
            Mul => (0xe59, 1),
            Div => (0xe5e, 1),
            Max => (0xe5f, 1),
            Min => (0xe5d, 1),
            Sqrt => (0xe51, 1),
            Comis => (0xe2f, 1),
            Rcp => (0xf4c, 0),
            Rsqrt => (0xf4e, 0),
            Scalef => (0xf2c, 0),
            Getexp => (0xf42, 0),
            Fma(FmaOp::AddSub | FmaOp::SubAdd, _) => return Err(Error::Operand),
            Fma(op, order) => {
                let (b, _) = simd38::Fma {
                    op,
                    order,
                    shape: FloatShape::Ps,
                }
                .fields()?;
                (map56::M6 | u16::from(b), 0)
            }
            Rndscale => (0xb08, 11),
            Getmant => (0xb26, 11),
            Reduce => (0xb56, 11),
            Class => (0xb66, 11),
            Compare => (0xbc2, 11),
        };
        construct::make(p, op, group, (bits / 8) as u8, options.modifiers()?, ops)
    }
}
