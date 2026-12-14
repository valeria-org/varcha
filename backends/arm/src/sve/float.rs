//! SVE floating-point selectors and checked immediate fields.
//! All indexed forms address a lane inside each 128-bit segment.
use super::*;
use a64::float::{compress, expand};

const MERGE: Arg = Pg(Policy::Merge, 10, 3);
const ZERO: Arg = Pg(Policy::Zero, 10, 3);
const FILTER: Arg = Pg(Policy::Filter, 10, 3);

/// Lanes with the same placement can describe single elements or complex
/// pairs, depending on the operation. Wide splits bit 0 from bits 2 and 1.
#[derive(Clone, Copy)]
pub(super) enum Lane {
    Half,
    Single,
    Double,
    Wide,
    Byte,
    // Integer widening operations with 32-bit inputs split bit 0 from bit 1.
    WideSingle,
}
impl Lane {
    pub(super) fn reg_width(self) -> u8 {
        if matches!(self, Self::Double | Self::WideSingle) {
            4
        } else {
            3
        }
    }
    #[inline]
    pub(super) fn mask(self) -> u32 {
        match self {
            Self::Half => 0x0058_0000,
            Self::Single => 0x0018_0000,
            Self::Double => 0x0010_0000,
            Self::Wide => 0x0018_0800,
            Self::Byte => 0x0018_0c00,
            Self::WideSingle => 0x0010_0800,
        }
    }
    pub(super) fn decode(self, w: u32) -> u32 {
        let pair = w >> 19 & 3;
        match self {
            Self::Half => pair | (w >> 22 & 1) << 2,
            Self::Single => pair,
            Self::Double => w >> 20 & 1,
            Self::Wide => pair << 1 | (w >> 11 & 1),
            Self::Byte => pair << 2 | (w >> 10 & 3),
            Self::WideSingle => (w >> 20 & 1) << 1 | (w >> 11 & 1),
        }
    }
    #[cfg(feature = "encode")]
    pub(super) fn encode(self, n: u64) -> Result<u32> {
        if n > u64::from(self.decode(self.mask())) {
            return Err(Error::Range);
        }
        let v = n as u32;
        Ok(match self {
            Self::Half => (v & 3) << 19 | (v >> 2) << 22,
            Self::Single => v << 19,
            Self::Double => v << 20,
            Self::Wide => (v >> 1) << 19 | (v & 1) << 11,
            Self::Byte => (v >> 2) << 19 | (v & 3) << 10,
            Self::WideSingle => (v >> 1) << 20 | (v & 1) << 11,
        })
    }
}

/// Mapping from Z register size to the scalar VFPExpandImm type code.
fn ty(s: u8) -> u32 {
    match s {
        1 => 3,
        2 => 0,
        _ => 1,
    }
}

/// Construct the exact IEEE-754 element bits of an SVE floating-point
/// immediate. The target instruction further restricts the allowed set.
pub fn fp_constant(element: Element, value: f64) -> Result<Operand<'static>> {
    if element == Element::B {
        return Err(Error::Operand);
    }
    if value.to_bits() == 0 {
        return Ok(Imm(0));
    }
    let raw = compress(value.to_bits(), 1)?;
    Ok(Imm(expand(raw, ty(element as u8))))
}
pub(crate) fn fp_immediate(i: &Instruction<'_>) -> Option<f64> {
    value(&Op::instruction_form(i)?, &i.operands)
}

/// The value of the floating-point immediate among the operands of a form.
pub(super) fn value(f: &Form, operands: &[Operand<'_>; 5]) -> Option<f64> {
    for (a, o) in f.args.iter().zip(operands) {
        if let (Float(s, kind), &Imm(v)) = (*a, o) {
            kind.encode(s, v).ok()?;
            if v == 0 {
                return Some(0.0);
            }
            return Some(f64::from_bits(expand(compress(v, ty(s)).ok()?, 1)));
        }
    }
    None
}

#[derive(Clone, Copy)]
pub(super) enum Constant {
    Zero,
    Add,
    Mul,
    MinMax,
    Move,
}
impl Constant {
    pub(super) fn width(self) -> u8 {
        match self {
            Self::Zero => 0,
            Self::Move => 8,
            _ => 1,
        }
    }
    pub(super) fn bits(self, s: u8, k: u32) -> u64 {
        // VFPExpandImm encodes 0.5, 1.0 and 2.0 as 60, 70 and 00 hex.
        let raw = match self {
            Self::Zero => return 0,
            Self::Add => {
                if k == 0 {
                    0x60
                } else {
                    0x70
                }
            }
            Self::Mul => {
                if k == 0 {
                    0x60
                } else {
                    0
                }
            }
            Self::MinMax => {
                if k == 0 {
                    return 0;
                } else {
                    0x70
                }
            }
            Self::Move => k,
        };
        expand(raw, ty(s))
    }
    pub(super) fn encode(self, s: u8, value: u64) -> Result<u32> {
        if matches!(self, Self::Move) {
            return compress(value, ty(s));
        }
        if self.bits(s, 0) == value {
            return Ok(0);
        }
        if self.width() != 0 && self.bits(s, 1) == value {
            return Ok(1);
        }
        Err(Error::Range)
    }
}

/// Precision checked when selecting a floating-point operation.
impl Element {
    fn fp_op(self, base: u32) -> Result<Op> {
        if self == Element::B {
            return Err(Error::Operand);
        }
        Ok(self.op(base))
    }
    /// Unpredicated FADD Zd.T, Zn.T, Zm.T. Returns [`Error::Operand`] for B.
    pub fn fadd(self) -> Result<Op> {
        self.fp_op(0x6500_0000)
    }
    /// FADD Zdn.T, Pg/M, Zdn.T, Zm.T under a merging predicate. Returns
    /// [`Error::Operand`] for B.
    pub fn fadd_merge(self) -> Result<Op> {
        self.fp_op(0x6500_8000)
    }
    /// FADD Zdn.T, Pg/M, Zdn.T, #imm with an immediate of 0.5 or 1.0.
    /// Returns [`Error::Operand`] for B.
    pub fn fadd_immediate(self) -> Result<Op> {
        self.fp_op(0x6518_8000)
    }
    /// FMLA Zda.T, Pg/M, Zn.T, Zm.T: fused multiply-add into the accumulator
    /// under a merging predicate. Returns [`Error::Operand`] for B.
    pub fn fmla_merge(self) -> Result<Op> {
        self.fp_op(0x6520_0000)
    }
    /// Unpredicated FMLA Zda.T, Zn.T, Zm.T\[imm\], with the lane counted in
    /// each 128-bit segment. The H form ID clears bit 22, which holds part of
    /// the lane. Returns [`Error::Operand`] for B.
    pub fn fmla_indexed(self) -> Result<Op> {
        if self == Element::H {
            Ok(Op(0x6420_0000))
        } else {
            self.fp_op(0x6420_0000)
        }
    }
    /// Rotation in degrees is the fifth operand.
    pub fn fcmla_merge(self) -> Result<Op> {
        self.fp_op(0x6400_0000)
    }
    /// The fourth operand indexes a complex pair in each 128-bit segment.
    /// Rotation in degrees is the fifth operand.
    pub fn fcmla_indexed(self) -> Result<Op> {
        match self {
            Element::H => Ok(Op(0x64a0_1000)),
            Element::S => Ok(Op(0x64e0_1000)),
            _ => Err(Error::Operand),
        }
    }
    /// FCADD Zdn.T, Pg/M, Zdn.T, Zm.T, #rot: complex add with a rotation of
    /// 90 or 270 degrees as the fifth operand. Returns [`Error::Operand`]
    /// for B.
    pub fn fcadd_merge(self) -> Result<Op> {
        self.fp_op(0x6400_8000)
    }
    /// Convert a vector between floating-point precisions under a merging
    /// predicate. The selected element is the destination precision.
    pub fn fcvt_from(self, source: Element) -> Result<Op> {
        use Element::*;
        Ok(Op(match (self, source) {
            (H, S) => 0x6588_a000,
            (S, H) => 0x6589_a000,
            (H, D) => 0x65c8_a000,
            (D, H) => 0x65c9_a000,
            (S, D) => 0x65ca_a000,
            (D, S) => 0x65cb_a000,
            _ => return Err(Error::Operand),
        }))
    }
    /// FDUP Zd.T, #imm, printed as FMOV: broadcast an eight-bit encoded
    /// floating-point immediate. Returns [`Error::Operand`] for B.
    pub fn fdup(self) -> Result<Op> {
        self.fp_op(0x2539_c000)
    }
    /// FCPY Zd.T, Pg/M, #imm, printed as FMOV: copy an eight-bit encoded
    /// floating-point immediate into the active elements. Returns
    /// [`Error::Operand`] for B.
    pub fn fcpy(self) -> Result<Op> {
        self.fp_op(0x0510_c000)
    }
    /// FMMLA Zda.T, Zn.T, Zm.T for S or D, which need [`F32MM`] or
    /// [`F64MM`]. Returns [`Error::Operand`] for B and H.
    pub fn fmmla(self) -> Result<Op> {
        if !matches!(self, Element::S | Element::D) {
            return Err(Error::Operand);
        }
        self.fp_op(0x6420_e400)
    }
}

pub(super) fn extra(w: u32, s: u8) -> Option<Form> {
    if s == 0 {
        return None;
    }
    let zd = VecReg(s, 0);
    let zn = VecReg(s, 5);
    Some(if w & 0xff20_fc00 == 0x0420_b000 {
        form("ftssel", [zd, zn, VecReg(s, 16), End], 6)
    } else if w & 0xff3f_fc00 == 0x0420_b800 {
        form("fexpa", [zd, zn, End, End], 2).streaming(SME2, ext::SSVE_FEXPA)
    } else if w & 0xff3f_e000 == 0x2539_c000 {
        shared("fdup", [zd, Float(s, Constant::Move), End, End], 0)
    } else if w & 0xff30_e000 == 0x0510_c000 {
        shared(
            "fcpy",
            [zd, Pg(Policy::Merge, 16, 4), Float(s, Constant::Move), End],
            3,
        )
    } else {
        return None;
    })
}

pub(super) fn lookup(w: u32, s: u8, k: u8, m: u8) -> Option<Form> {
    let zd = VecReg(s, 0);
    let zn = VecReg(s, 5);
    let zm = VecReg(s, 16);
    let scalar = Scalar(s, 0);
    let pd = PredReg(s, 0);
    let alt = w & 16 != 0;
    let group = k >> 3;
    let op = w & 0xff20_0000;
    if op == 0x6420_0000 {
        return indexed_and_widening(s, k);
    }
    if group == 5 && op != 0x6520_0000 {
        return conversions(op == 0x6400_0000, s, m);
    }
    if s == 0 {
        return None;
    }
    if op == 0x6520_0000 {
        let name = (&[
            "fmla", "fmls", "fnmla", "fnmls", "fmad", "fmsb", "fnmad", "fnmsb",
        ])[usize::from(group)];
        return Some(form(name, [zd, MERGE, zn, zm], 15));
    }
    if op == 0x6400_0000 {
        return Some(match group {
            0..=3 => form("fcmla", [zd, MERGE, zn, zm], 15).rotation(ComplexRotation(false)),
            4 if m <= 1 => form("fcadd", [zd, MERGE, zd, zn], 14).rotation(ComplexRotation(true)),
            4 if matches!(m, 16 | 20..=23) => {
                let name = if m == 16 {
                    "faddp"
                } else {
                    (&["fmaxnmp", "fminnmp", "fmaxp", "fminp"])[usize::from(m - 20)]
                };
                form(name, [zd, MERGE, zd, zn], 14).sve2()
            }
            _ => return None,
        });
    }
    let arith = &[
        "fadd", "fsub", "fmul", "fsubr", "fmaxnm", "fminnm", "fmax", "fmin", "fabd", "fscale",
        "fmulx", "", "fdivr", "fdiv",
    ];
    Some(match group {
        0 if matches!(k, 0..=3 | 6 | 7) => {
            let name = (&[
                "fadd", "fsub", "fmul", "ftsmul", "", "", "frecps", "frsqrts",
            ])[usize::from(k)];
            form(name, [zd, zn, zm, End], 6)
        }
        1 => match m {
            0 | 4..=7 => {
                let name = if m == 0 {
                    "faddv"
                } else {
                    (&["fmaxnmv", "fminnmv", "fmaxv", "fminv"])[usize::from(m - 4)]
                };
                form(name, [scalar, FILTER, zn, End], 6)
            }
            14 | 15 if k == 12 => form(
                if m == 14 { "frecpe" } else { "frsqrte" },
                [zd, zn, End, End],
                2,
            ),
            16..=19 if m < 18 || !alt => {
                let name = match m {
                    16 => {
                        if alt {
                            "fcmgt"
                        } else {
                            "fcmge"
                        }
                    }
                    17 => {
                        if alt {
                            "fcmle"
                        } else {
                            "fcmlt"
                        }
                    }
                    18 => "fcmeq",
                    _ => "fcmne",
                };
                form(name, [pd, ZERO, zn, Float(s, Constant::Zero)], 6)
            }
            24 => form("fadda", [scalar, FILTER, scalar, zn], 14),
            _ => return None,
        },
        2 | 3 | 6 | 7 => {
            let name = match (group, alt) {
                (2, false) => "fcmge",
                (2, true) => "fcmgt",
                (3, false) => "fcmeq",
                (3, true) => "fcmne",
                (6, false) => "fcmuo",
                (6, true) => "facge",
                (7, true) => "facgt",
                _ => return None,
            };
            // FCM and FAC write a predicate only. Unlike integer CMP,
            // these floating-point tests leave NZCV unchanged.
            form(name, [pd, ZERO, zn, zm], 14)
        }
        4 if matches!(m, 0..=10 | 12 | 13) => form(arith[usize::from(m)], [zd, MERGE, zd, zn], 14),
        4 if (16..24).contains(&m) && k == 32 => form("ftmad", [zd, zd, zn, UImm(16, 3)], 6),
        4 if m >= 24 && w & 0x3c0 == 0 => {
            let kind = match m {
                24 | 25 | 27 => Constant::Add,
                26 => Constant::Mul,
                _ => Constant::MinMax,
            };
            form(
                arith[usize::from(m - 24)],
                [zd, MERGE, zd, Float(s, kind)],
                6,
            )
        }
        _ => return None,
    })
}

pub(super) fn conversions(top: bool, s: u8, m: u8) -> Option<Form> {
    let unary =
        |name, d, n| form(name, [VecReg(d, 0), MERGE, VecReg(n, 5), End], 7).streaming(SME, 0);
    if s == 0 && m == 10 {
        return Some(unary(if top { "fcvtxnt" } else { "fcvtx" }, 2, 3).sve2());
    }
    if s == 2 && m == 10 {
        return Some(
            unary(if top { "bfcvtnt" } else { "bfcvt" }, 1, 2)
                .requires(BF16)
                .streaming(SME | BF16, 0),
        );
    }
    if (s >= 2 && matches!(m, 8 | 9) && (!top || s == 2)) || (s == 3 && matches!(m, 10 | 11)) {
        let small = if m >= 10 { 2 } else { 1 };
        let (d, n) = if m & 1 == 0 { (small, s) } else { (s, small) };
        return Some(if top {
            unary(if m & 1 == 0 { "fcvtnt" } else { "fcvtlt" }, d, n).sve2()
        } else {
            unary("fcvt", d, n)
        });
    }
    if top {
        return None;
    }
    Some(match m {
        0..=4 | 6 | 7 if s > 0 => unary(
            (&[
                "frintn", "frintp", "frintm", "frintz", "frinta", "", "frintx", "frinti",
            ])[usize::from(m)],
            s,
            s,
        ),
        12 | 13 if s > 0 => unary(if m == 12 { "frecpx" } else { "fsqrt" }, s, s),
        26 | 28 | 30 if s == 0 => unary("flogb", (m - 24) / 2, (m - 24) / 2).sve2(),
        16..=31 => {
            // The same selectors describe both conversion directions.
            // Their widths are irregular for conversions to or from H.
            let (fp, int) = match (s, m & 6) {
                (1, n @ (2 | 4 | 6)) => (1, n / 2),
                (2, 4) => (2, 2),
                (3, 0) => (3, 2),
                (3, 4) => (2, 3),
                (3, 6) => (3, 3),
                _ => return None,
            };
            let unsigned = m & 1 != 0;
            if m & 8 == 0 {
                unary(if unsigned { "ucvtf" } else { "scvtf" }, fp, int)
            } else {
                unary(if unsigned { "fcvtzu" } else { "fcvtzs" }, int, fp)
            }
        }
        _ => return None,
    })
}

fn indexed_and_widening(s: u8, k: u8) -> Option<Form> {
    let acc = VecReg(2, 0);
    let h = VecReg(1, 5);
    let hm = VecReg(1, 16);
    let idx = |name, d, n, lane| {
        form(
            name,
            [VecReg(d, 0), VecReg(n, 5), Indexed(n, lane), Index(lane)],
            if name == "fmul" { 6 } else { 7 },
        )
    };
    Some(match k {
        0 | 1 | 8 => {
            let name = match k {
                0 => "fmla",
                1 => "fmls",
                _ => "fmul",
            };
            let lane = match s {
                0 | 1 => Lane::Half,
                2 => Lane::Single,
                _ => Lane::Double,
            };
            idx(name, s.max(1), s.max(1), lane)
        }
        4..=7 if s >= 2 => idx(
            "fcmla",
            s - 1,
            s - 1,
            if s == 2 { Lane::Single } else { Lane::Double },
        )
        .rotation(Rotation),
        16 if s == 1 => idx("bfdot", 2, 1, Lane::Single).requires(BF16),
        32 if s == 1 => form("bfdot", [acc, h, hm, End], 7).requires(BF16),
        16..=19 | 24..=27 | 32 | 33 | 40 | 41
            if s == 2 || s == 3 && matches!(k, 16..=19 | 32 | 33) =>
        {
            let name = if s == 3 {
                (&["bfmlalb", "bfmlalt"])[usize::from(k & 1)]
            } else {
                (&["fmlalb", "fmlalt", "fmlslb", "fmlslt"])[usize::from((k >> 2 & 2) | (k & 1))]
            };
            let f = if k < 32 {
                idx(name, 2, 1, Lane::Wide)
            } else {
                form(name, [acc, h, hm, End], 7)
            };
            if s == 3 { f.requires(BF16) } else { f.sve2() }
        }
        57 if s == 1 => form("bfmmla", [acc, h, hm, End], 7).requires(BF16),
        57 if s >= 2 => form("fmmla", [VecReg(s, 0), VecReg(s, 5), VecReg(s, 16), End], 7)
            .requires(if s == 2 { F32MM } else { F64MM }),
        _ => return None,
    })
}
