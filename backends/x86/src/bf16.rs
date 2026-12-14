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
    Add,
    Sub,
    Mul,
    Div,
    Max,
    Min,
    Sqrt,
    Rcp,
    Rsqrt,
    Scalef,
    Getexp,
    Getmant,
    Reduce,
    Rndscale,
    Fma(FmaOp, FmaOrder),
    Compare,
    Class,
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
