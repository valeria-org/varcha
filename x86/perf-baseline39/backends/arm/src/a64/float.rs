//! A64 scalar floating point and the register bank shared with Advanced SIMD.
use super::*;
use FpView::*;

/// Register views over the same numbered V register. For instance D and
/// V2D at index 5 refer to the low double and both doubles of V5.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u16)]
pub enum FpView {
    B,
    H,
    S,
    D,
    Q,
    V8B,
    V16B,
    V4H,
    V8H,
    V2S,
    V4S,
    V1D,
    V2D,
    V1Q,
    V2H,
}

const VIEWS: [FpView; 15] = [
    B, H, S, D, Q, V8B, V16B, V4H, V8H, V2S, V4S, V1D, V2D, V1Q, V2H,
];
const FIRST: u16 = 192;

impl FpView {
    /// Create a checked register number suitable for Operand::Reg.
    pub fn reg(self, index: u8) -> Result<u16> {
        if index > 31 {
            return Err(Error::Operand);
        }
        Ok(FIRST + (self as u16) * 32 + index as u16)
    }
    pub(crate) fn op(self, index: u32) -> Operand<'static> {
        Reg(FIRST + (self as u16) * 32 + (index & 31) as u16)
    }
    pub(super) fn vector(size: u32, q: bool) -> Self {
        VIEWS[5 + 2 * size as usize + usize::from(q)]
    }
    pub(crate) fn scalar(size: u32) -> Self {
        VIEWS[size as usize]
    }
    /// Number of elements selected by this view.
    pub fn lanes(self) -> u16 {
        match self {
            V16B => 16,
            V8B | V8H => 8,
            V4H | V4S => 4,
            V2S | V2D | V2H => 2,
            _ => 1,
        }
    }
    /// Size in bits of one element, including the single Q view.
    pub fn element_bits(self) -> u16 {
        match self {
            B | V8B | V16B => 8,
            H | V4H | V8H | V2H => 16,
            S | V2S | V4S => 32,
            D | V1D | V2D => 64,
            Q | V1Q => 128,
        }
    }
}

/// Recover a register's view and index, excluding SVE and non-FP registers.
pub fn fp_register(id: u16) -> Option<(FpView, u8)> {
    let k = id.checked_sub(FIRST)?;
    Some((*VIEWS.get((k >> 5) as usize)?, (k & 31) as u8))
}

fn scalar(ty: u32) -> Result<FpView> {
    match ty {
        0 => Ok(S),
        1 => Ok(D),
        3 => Ok(H),
        _ => Err(Error::Unsupported),
    }
}

// VFPExpandImm builds an IEEE sign, a biased signed three-bit exponent
// and four high fraction bits. Keep the actual operand bits in the IR.
pub(crate) fn expand(imm8: u32, ty: u32) -> u64 {
    let (shift, bias, sign) = match ty {
        0 => (19, 127, 31),
        1 => (48, 1023, 63),
        _ => (6, 15, 15),
    };
    let exponent = ((imm8 >> 4 ^ 4) & 7) + bias - 3;
    (u64::from(imm8 >> 7 & 1) << sign) | (u64::from(exponent << 4 | imm8 & 15) << shift)
}

pub(crate) fn compress(value: u64, ty: u32) -> Result<u32> {
    let (shift, sign) = match ty {
        0 => (19, 31),
        1 => (48, 63),
        3 => (6, 15),
        _ => return Err(Error::Invalid),
    };
    // The biased exponent ends with the original low three exponent bits.
    let raw = (((value >> sign) & 1) << 7 | (value >> shift & 127)) as u32;
    if expand(raw, ty) != value {
        return Err(Error::Range);
    }
    Ok(raw)
}

/// Exact numerical value of a scalar or vector FMOV, AArch32 VMOV or an SVE
/// floating-point constant. The operand itself contains its IEEE-754 bit
/// pattern at element precision. An integer CPY/DUP zero alias is excluded.
pub fn fp_immediate(i: &Instruction<'_>) -> Option<f64> {
    if i.profile.target != Target::Arm {
        return None;
    }
    if i.profile.mode != 64 {
        return vfp::immediate(i)
            .or_else(|| neon::immediate(i))
            .or_else(|| mve::immediate(i));
    }
    if i.modifiers & SCALABLE != 0 {
        return sve::fp_immediate(i);
    }
    let ty = match i.code {
        0x0f00_f400 | 0x4f00_f400 => 0,
        0x6f00_f400 => 1,
        0x0f00_fc00 | 0x4f00_fc00 => 3,
        code if code & 0xff3f_ffff == 0x1e20_1000 => code >> 22 & 3,
        _ => return None,
    };
    let Imm(value) = i.operands[1] else {
        return None;
    };
    let raw = compress(value, ty).ok()?;
    Some(f64::from_bits(expand(raw, 1)))
}

pub(super) fn decode(i: &mut Instruction<'_>, w: u32) -> Result<()> {
    if i.profile.options & NO_FP != 0 {
        return Err(Error::Unsupported);
    }
    if let Some(form) = crate::simd::mixed::scalar(w) {
        return form.decode(i, w);
    }
    let ty = w >> 22 & 3;
    let view = scalar(ty)?;
    let d = view.op(w);
    let n = view.op(w >> 5);
    let m = view.op(w >> 16);
    let x = w >> 31 != 0;
    // Conversions between H and S/D are present without FP16 arithmetic.
    let unary = w & 0xff20_7c00 == 0x1e20_4000;
    let function = w >> 15 & 63;
    if ty == 3 && i.profile.options & FP16 == 0 && !(unary && matches!(function, 4 | 5)) {
        return Err(Error::Unsupported);
    }
    if w & 0xffff_fc00 == 0x1e63_4000 && i.profile.options & BF16 != 0 {
        set(i, 0x1e63_4000, "bfcvt", &[H.op(w), S.op(w >> 5)], 2, 1);
    } else if w & 0xffff_fc00 == 0x1e7e_0000 && i.profile.options & JSCVT != 0 {
        set(
            i,
            0x1e7e_0000,
            "fjcvtzs",
            &[Reg((w & 31) as u16), D.op(w >> 5)],
            2,
            1,
        );
        i.effects.written = Z;
        i.effects.cleared = N | C | V;
    } else if w >> 24 == 0x1f {
        let op = (w >> 20 & 2 | w >> 15 & 1) as usize;
        set(
            i,
            w & 0xffe0_8000,
            ["fmadd", "fmsub", "fnmadd", "fnmsub"][op],
            &[d, n, m, view.op(w >> 10)],
            14,
            1,
        );
    } else if w & 0x7f20_0000 == 0x1e00_0000 || w & 0x7f20_fc00 == 0x1e20_0000 {
        let fixed = w >> 21 & 1 == 0;
        let key = w >> 16 & 31;
        if fixed && !matches!(key, 2 | 3 | 24 | 25) {
            return Err(Error::Unsupported);
        }
        let name = match key {
            0 => "fcvtns",
            1 => "fcvtnu",
            2 => "scvtf",
            3 => "ucvtf",
            4 => "fcvtas",
            5 => "fcvtau",
            6 | 7 if ty == 3 || ty == u32::from(x) => "fmov",
            8 => "fcvtps",
            9 => "fcvtpu",
            16 => "fcvtms",
            17 => "fcvtmu",
            24 => "fcvtzs",
            25 => "fcvtzu",
            _ => return Err(Error::Unsupported),
        };
        let (dst, src) = if matches!(key, 2 | 3 | 7) {
            (d, Reg(gp(w >> 5 & 31, x, false)))
        } else {
            (Reg(gp(w & 31, x, false)), n)
        };
        if fixed {
            let fbits = 64 - (w >> 10 & 63);
            if !x && fbits > 32 {
                return Err(Error::Invalid);
            }
            set(
                i,
                w & 0xffff_0000,
                name,
                &[dst, src, Imm(fbits as u64)],
                2,
                1,
            );
        } else {
            set(i, w & 0xffff_fc00, name, &[dst, src], 2, 1);
        }
    } else if x || w >> 24 != 0x1e {
        return Err(Error::Unsupported);
    } else if unary {
        let (name, dst) = match function {
            0..=3 => (["fmov", "fabs", "fneg", "fsqrt"][function as usize], d),
            4 | 5 | 7 if function - 4 != ty => ("fcvt", scalar(function - 4)?.op(w)),
            16..=19 if ty < 2 && i.profile.options & FRINTTS != 0 => (
                ["frint32z", "frint32x", "frint64z", "frint64x"][(function - 16) as usize],
                d,
            ),
            8..=12 | 14..=15 => (
                [
                    "frintn", "frintp", "frintm", "frintz", "frinta", "", "frintx", "frinti",
                ][(function - 8) as usize],
                d,
            ),
            _ => return Err(Error::Unsupported),
        };
        set(i, w & 0xffff_fc00, name, &[dst, n], 2, 1);
    } else if w & 0xfc00 == 0x2000 && w & 7 == 0 {
        let zero = w & 8 != 0;
        if zero && w >> 16 & 31 != 0 {
            return Err(Error::Invalid);
        }
        set(
            i,
            w & 0xffe0_fc1f,
            if w & 16 == 0 { "fcmp" } else { "fcmpe" },
            &[n, if zero { Imm(0) } else { m }],
            if zero { 1 } else { 3 },
            0,
        );
        i.effects.written = NZCV;
    } else if w & 0x1fe0 == 0x1000 {
        let value = expand(w >> 13 & 255, ty);
        set(i, w & 0xffe0_1fe0, "fmov", &[d, Imm(value)], 0, 1);
    } else if w & 0x0c00 == 0x0400 {
        set(
            i,
            w & 0xffe0_0c10,
            if w & 16 == 0 { "fccmp" } else { "fccmpe" },
            &[n, m, Imm((w & 15) as u64)],
            3,
            0,
        );
        pred(i, w >> 12 & 15);
        i.effects.written = NZCV;
    } else if w & 0x0c00 == 0x0c00 {
        set(i, w & 0xffe0_0c00, "fcsel", &[d, n, m], 6, 1);
        pred(i, w >> 12 & 15);
    } else if w & 0x0c00 == 0x0800 {
        let name = [
            "fmul", "fdiv", "fadd", "fsub", "fmax", "fmin", "fmaxnm", "fminnm", "fnmul",
        ]
        .get((w >> 12 & 15) as usize)
        .ok_or(Error::Unsupported)?;
        set(i, w & 0xffe0_fc00, name, &[d, n, m], 6, 1);
    } else {
        return Err(Error::Unsupported);
    }
    Ok(())
}

#[cfg(feature = "encode")]
pub(super) fn encode(i: &Instruction<'_>) -> Result<u32> {
    if let Some(form) = crate::simd::mixed::scalar(i.code) {
        return form.encode(i);
    }
    let op = i.code;
    let [a, b, c, d, _] = i.operands;
    let cond = || {
        condition(i)
            .map(|v| u32::from(v) << 12)
            .ok_or(Error::Operand)
    };
    let bits = if op >> 24 == 0x1f {
        r(a)? | r(b)? << 5 | r(c)? << 16 | r(d)? << 10
    } else if op & 0x20_0000 == 0 {
        let fbits = imm(c)?;
        if !(1..=if op >> 31 == 0 { 32 } else { 64 }).contains(&fbits) {
            return Err(Error::Range);
        }
        r(a)? | r(b)? << 5 | (64 - fbits) << 10
    } else if op & 0xfc00 == 0x2000 {
        r(a)? << 5 | if op & 8 != 0 { 0 } else { r(b)? << 16 }
    } else if op & 0x1fe0 == 0x1000 {
        let Imm(v) = b else {
            return Err(Error::Operand);
        };
        r(a)? | compress(v, op >> 22 & 3)? << 13
    } else {
        match op & 0xc00 {
            0x400 => {
                if imm(c)? > 15 {
                    return Err(Error::Range);
                }
                imm(c)? | r(a)? << 5 | r(b)? << 16 | cond()?
            }
            0xc00 => r(a)? | r(b)? << 5 | r(c)? << 16 | cond()?,
            0x800 => r(a)? | r(b)? << 5 | r(c)? << 16,
            _ => r(a)? | r(b)? << 5,
        }
    };
    Ok(op | bits)
}
