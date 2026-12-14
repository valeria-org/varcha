//! Scalar data processing. Discriminants are the fixed bits without the
//! coprocessor selector (precision) or any register fields.
use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Scalar {
    Mla = 0xee000000,
    Mls = 0xee000040,
    Nmls = 0xee100000,
    Nmla = 0xee100040,
    Mul = 0xee200000,
    Nmul = 0xee200040,
    Add = 0xee300000,
    Sub = 0xee300040,
    Div = 0xee800000,
    Fnms = 0xee900000,
    Fnma = 0xee900040,
    Fma = 0xeea00000,
    Fms = 0xeea00040,
    SelectEq = 0xfe000000,
    SelectVs = 0xfe100000,
    SelectGe = 0xfe200000,
    SelectGt = 0xfe300000,
    MaxNum = 0xfe800000,
    MinNum = 0xfe800040,
    Move = 0xeeb00040,
    Absolute = 0xeeb000c0,
    Negate = 0xeeb10040,
    Sqrt = 0xeeb100c0,
    Compare = 0xeeb40040,
    CompareException = 0xeeb400c0,
    CompareZero = 0xeeb50040,
    CompareZeroException = 0xeeb500c0,
    RoundCurrent = 0xeeb60040,
    RoundZero = 0xeeb600c0,
    RoundExact = 0xeeb70040,
    RoundAway = 0xfeb80040,
    RoundEven = 0xfeb90040,
    RoundPlus = 0xfeba0040,
    RoundMinus = 0xfebb0040,
    FromUnsigned = 0xeeb80040,
    FromSigned = 0xeeb800c0,
    ToUnsignedCurrent = 0xeebc0040,
    ToSignedCurrent = 0xeebd0040,
    ToUnsignedZero = 0xeebc00c0,
    ToSignedZero = 0xeebd00c0,
    ToUnsignedAway = 0xfebc0040,
    ToSignedAway = 0xfebc00c0,
    ToUnsignedEven = 0xfebd0040,
    ToSignedEven = 0xfebd00c0,
    ToUnsignedPlus = 0xfebe0040,
    ToSignedPlus = 0xfebe00c0,
    ToUnsignedMinus = 0xfebf0040,
    ToSignedMinus = 0xfebf00c0,
    FromHalfBottom = 0xeeb20040,
    FromHalfTop = 0xeeb200c0,
    ToHalfBottom = 0xeeb30040,
    ToHalfTop = 0xeeb300c0,
    ChangePrecision = 0xeeb700c0,
    Immediate = 0xeeb00000,
}

impl Precision {
    /// For ChangePrecision use the source precision. For half conversions
    /// use the other precision (F32 or F64). Use [Op::BFLOAT_BOTTOM] or
    /// [Op::BFLOAT_TOP] to convert a single to a BF16 halfword.
    pub fn scalar(self, kind: Scalar) -> Result<Op> {
        if self == F16
            && matches!(
                kind,
                Scalar::Move
                    | Scalar::FromHalfTop
                    | Scalar::FromHalfBottom
                    | Scalar::ToHalfTop
                    | Scalar::ToHalfBottom
                    | Scalar::ChangePrecision
            )
        {
            return Err(Error::Operand);
        }
        Ok(Op(kind as u32 | self.field()))
    }
    /// In-place conversion. Set to_fixed for FP to fixed-point, clear it
    /// for the reverse. Fractional bit count is a separate operand.
    pub fn fixed(self, to_fixed: bool, signed: bool, bits: u8) -> Result<Op> {
        if !matches!(bits, 16 | 32) {
            return Err(Error::Range);
        }
        Ok(Op(0xeeba0040
            | self.field()
            | u32::from(to_fixed) << 18
            | u32::from(!signed) << 16
            | u32::from(bits == 32) << 7))
    }
}
impl Op {
    pub const MOVE_HIGH: Self = Self(0xfeb00a40);
    pub const INSERT_HIGH: Self = Self(0xfeb00ac0);
    pub const BFLOAT_BOTTOM: Self = Self(0xeeb30940);
    pub const BFLOAT_TOP: Self = Self(0xeeb309c0);
    pub const JAVASCRIPT: Self = Self(0xeeb90bc0);
}

pub(super) fn form(w: u32, p: Precision) -> Option<Form> {
    let three = w & !0x004f_f0af;
    let field = p.field();
    let name = match three & !0xf00 {
        0xee000000 => "vmla",
        0xee000040 => "vmls",
        0xee100000 => "vnmls",
        0xee100040 => "vnmla",
        0xee200000 => "vmul",
        0xee200040 => "vnmul",
        0xee300000 => "vadd",
        0xee300040 => "vsub",
        0xee800000 => "vdiv",
        0xee900000 => "vfnms",
        0xee900040 => "vfnma",
        0xeea00000 => "vfma",
        0xeea00040 => "vfms",
        0xfe000000 => "vseleq",
        0xfe100000 => "vselvs",
        0xfe200000 => "vselge",
        0xfe300000 => "vselgt",
        0xfe800000 => "vmaxnm",
        0xfe800040 => "vminnm",
        _ => "",
    };
    if !name.is_empty() {
        let mut f = Form::new(three, p, Three, name);
        f.suffix[0] = p.suffix();
        f.merge = matches!(
            name,
            "vmla" | "vmls" | "vnmla" | "vnmls" | "vfma" | "vfms" | "vfnma" | "vfnms"
        );
        f.fp_math = !name.starts_with("vsel");
        return Some(f);
    }
    let base = w & !0x0040_f02f;
    if w & !0x004f_f00f == 0xeeb0_0000 | field {
        let mut f = Form::new(0xeeb0_0000 | field, p, Immediate, "vmov");
        f.suffix[0] = p.suffix();
        return Some(f);
    }
    let mut f = Form::new(base, p, Unary, "vcvt");
    f.suffix[0] = p.suffix();
    f.fp_math = true;
    let second = base & 0x80 != 0;
    let key = base & !0xf00;
    match key {
        0xeeb00040 if p != F16 => {
            f.name = "vmov";
            f.fp_math = false;
        }
        0xeeb000c0 => {
            f.name = "vabs";
            f.fp_math = false;
        }
        0xeeb10040 => {
            f.name = "vneg";
            f.fp_math = false;
        }
        0xeeb100c0 => f.name = "vsqrt",
        0xfeb00040 | 0xfeb000c0 if p == F32 => {
            f.name = if second { "vins" } else { "vmovx" };
            f.merge = second;
            f.feature = FP16;
            f.suffix[0] = "f16";
            f.fp_math = false;
        }
        0xeeb20040 | 0xeeb200c0 if p != F16 => {
            f.name = if second { "vcvtt" } else { "vcvtb" };
            f.m = F16;
            f.suffix[1] = "f16";
        }
        0xeeb30040 | 0xeeb300c0 => {
            f.name = if second { "vcvtt" } else { "vcvtb" };
            f.merge = true;
            f.d = F16;
            if p == F16 {
                f.feature = BF16;
                f.m = F32;
                f.suffix = ["bf16", "f32"];
            } else {
                f.suffix = ["f16", p.suffix()];
            }
        }
        0xeeb40040 | 0xeeb400c0 | 0xeeb50040 | 0xeeb500c0 => {
            f.name = if second { "vcmpe" } else { "vcmp" };
            f.shape = if key & 0x10000 != 0 {
                if w & 0x2f != 0 {
                    return None;
                }
                Zero
            } else {
                Compare
            };
        }
        0xeeb60040 => f.name = "vrintr",
        0xeeb600c0 => f.name = "vrintz",
        0xeeb70040 => f.name = "vrintx",
        0xeeb700c0 if p != F16 => {
            f.d = if p == F32 { F64 } else { F32 };
            f.suffix = [f.d.suffix(), p.suffix()];
        }
        0xeeb80040 | 0xeeb800c0 => {
            f.m = F32;
            f.suffix[1] = if second { "s32" } else { "u32" };
        }
        0xeeb900c0 if p == F64 => {
            f.name = "vjcvt";
            f.d = F32;
            f.suffix = ["s32", "f64"];
            f.feature = JSCVT;
        }
        0xeebc0040 | 0xeebc00c0 | 0xeebd0040 | 0xeebd00c0 => {
            f.name = if second { "vcvt" } else { "vcvtr" };
            f.d = F32;
            f.suffix = [if key & 0x10000 != 0 { "s32" } else { "u32" }, p.suffix()];
        }
        0xfeb80040 | 0xfeb90040 | 0xfeba0040 | 0xfebb0040 => {
            f.name = ["vrinta", "vrintn", "vrintp", "vrintm"][(key >> 16 & 3) as usize];
        }
        _ if key & !0x00030080 == 0xfebc0040 => {
            f.name = ["vcvta", "vcvtn", "vcvtp", "vcvtm"][(key >> 16 & 3) as usize];
            f.d = F32;
            f.suffix = [if second { "s32" } else { "u32" }, p.suffix()];
        }
        _ if key & !0x00050080 == 0xeeba0040 => {
            let ty = match (key & 0x10000 != 0, second) {
                (false, false) => "s16",
                (false, true) => "s32",
                (true, false) => "u16",
                (true, true) => "u32",
            };
            f.shape = Fixed;
            f.suffix = if key & 0x40000 != 0 {
                [ty, p.suffix()]
            } else {
                [p.suffix(), ty]
            };
        }
        _ => return None,
    }
    Some(f)
}

pub(super) fn unpack(i: &mut Instruction<'_>, w: u32, code: u32, f: Form) -> Result<()> {
    let d = f.d.operand(w, 12, 22);
    let m = f.m.operand(w, 0, 5);
    let merge = u8::from(f.merge);
    match f.shape {
        Three => {
            set(
                i,
                code,
                f.name,
                &[d, f.precision.operand(w, 16, 7), m],
                6 | merge,
                1,
            );
            if !f.fp_math {
                i.effects.read |= [ZF, VF, NF | VF, NF | VF | ZF][(w >> 20 & 3) as usize];
            }
        }
        Compare | Zero => {
            let zero = f.shape == Zero;
            set(
                i,
                code,
                f.name,
                &[d, if zero { Imm(0) } else { m }],
                if zero { 1 } else { 3 },
                0,
            );
            i.effects.written |= FPSCR_NZCV;
        }
        Fixed => {
            let width = if w & 128 == 0 { 16 } else { 32 };
            let encoded = w << 1 & 30 | w >> 5 & 1;
            if encoded > width {
                return Err(Error::Invalid);
            }
            set(
                i,
                code,
                f.name,
                &[d, d, Imm(u64::from(width - encoded))],
                2,
                1,
            );
        }
        Immediate => {
            let n = w >> 12 & 240 | w & 15;
            let value = a64::float::expand(n, f.precision.ty());
            set(i, code, f.name, &[d, Imm(value)], 0, 1);
        }
        Unary => {
            set(i, code, f.name, &[d, m], 2 | merge, 1);
            if f.op == Op::JAVASCRIPT {
                i.effects.written |= ZF << 9;
                i.effects.cleared |= (NF | CF | VF) << 9;
            }
        }
        _ => return Err(Error::Invalid),
    }
    if f.fp_math {
        i.effects.read |= FPSCR_CONTROL | FPSCR_EXCEPTIONS;
        i.effects.written |= FPSCR_EXCEPTIONS;
    }
    Ok(())
}
