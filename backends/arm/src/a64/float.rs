//! A64 scalar floating point and the register bank shared with Advanced SIMD.
use super::*;
use FpView::*;

/// Register views over the same numbered V register. For instance D and
/// V2D at index 5 refer to the low double and both doubles of V5.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u16)]
pub enum FpView {
    /// Bn: the low 8 bits.
    B,
    /// Hn: the low 16 bits.
    H,
    /// Sn: the low 32 bits.
    S,
    /// Dn: the low 64 bits.
    D,
    /// Qn: all 128 bits.
    Q,
    /// Vn.8B: eight bytes in the low 64 bits.
    V8B,
    /// Vn.16B: sixteen bytes.
    V16B,
    /// Vn.4H: four halfwords in the low 64 bits.
    V4H,
    /// Vn.8H: eight halfwords.
    V8H,
    /// Vn.2S: two words in the low 64 bits.
    V2S,
    /// Vn.4S: four words.
    V4S,
    /// Vn.1D: one doubleword in the low 64 bits.
    V1D,
    /// Vn.2D: two doublewords.
    V2D,
    /// Vn.1Q: one 128-bit element, the PMULL and PMULL2 destination.
    V1Q,
    /// Vn.2H: two halfwords in the low 32 bits, as in FP16 scalar pairwise
    /// operations and the sources of FMLAL and FMLSL into Vd.2S.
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
        #[cfg(not(feature = "wip-arm32"))]
        return None;
        #[cfg(feature = "wip-arm32")]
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

// Indexed by the encoding fields, shared with mnemonic selection.
pub(crate) const FUSED: [&str; 4] = ["fmadd", "fmsub", "fnmadd", "fnmsub"];
pub(crate) const BINARY: [&str; 9] = [
    "fmul", "fdiv", "fadd", "fsub", "fmax", "fmin", "fmaxnm", "fminnm", "fnmul",
];
pub(crate) const UNARY: [&str; 20] = [
    "fmov", "fabs", "fneg", "fsqrt", "fcvt", "fcvt", "", "fcvt", "frintn", "frintp", "frintm",
    "frintz", "frinta", "", "frintx", "frinti", "frint32z", "frint32x", "frint64z", "frint64x",
];
pub(crate) const CONVERT: [&str; 26] = [
    "fcvtns", "fcvtnu", "scvtf", "ucvtf", "fcvtas", "fcvtau", "", "", "fcvtps", "fcvtpu", "", "",
    "", "", "", "", "fcvtms", "fcvtmu", "", "", "", "", "", "", "fcvtzs", "fcvtzu",
];

// Check the assigned form after identifying it, so a disabled profile
// retains its operands. FEAT_FPRCVT has its own check in mixed::Form.
fn enabled(p: Profile, code: u32) -> bool {
    let feature = feature(code);
    p.options & (NO_FP | feature) == feature
}

pub(crate) fn feature(code: u32) -> u64 {
    match code {
        0x1e63_4000 => BF16,
        0x1e7e_0000 => JSCVT,
        _ if code & 0xff20_7c00 == 0x1e20_4000 && matches!(code >> 15 & 63, 16..=19) => FRINTTS,
        // FCVT between H and S/D predates FP16 arithmetic.
        0x1ee2_4000 | 0x1ee2_c000 => 0,
        _ if code >> 22 & 3 == 3 => FP16,
        _ => 0,
    }
}

// The full and compact readers share a single classifier. Name selection,
// immediate expansion and operand access stay off the scan path.
#[derive(Clone, Copy)]
enum Layout {
    HighMove,
    Bfcvt,
    Fjcvtzs,
    Fused,
    Fixed,
    Convert,
    Mixed,
    Unary,
    Compare,
    Immediate,
    Conditional,
    Select,
    Binary,
}

use Layout::*;

fn classify(w: u32) -> Result<Layout> {
    let ty = w >> 22 & 3;
    let x = w >> 31 != 0;
    if ty == 2 {
        // This type is otherwise reserved. The high lane of a D pair
        // belongs to scalar FMOV, even when Advanced SIMD is disabled.
        return if lane::high_move(w) {
            Ok(HighMove)
        } else {
            Err(Error::Unsupported)
        };
    }
    if w >> 24 == 0x1f {
        return Ok(Fused);
    }
    if w & 0x7f20_0000 == 0x1e00_0000 {
        if !matches!(w >> 16 & 31, 2 | 3 | 24 | 25) {
            return Err(Error::Unsupported);
        }
        if !x && w & 0x8000 == 0 {
            return Err(Error::Invalid);
        }
        return Ok(Fixed);
    }
    if w & 0x7f20_fc00 == 0x1e20_0000 {
        return match w >> 16 & 31 {
            6 | 7 if ty == 3 || ty == u32::from(x) => Ok(Convert),
            0..=5 | 8 | 9 | 16 | 17 | 24 | 25 => Ok(Convert),
            30 if w & 0xffff_fc00 == 0x1e7e_0000 => Ok(Fjcvtzs),
            // The mixed catalog validates the remaining conversion selectors.
            _ => Ok(Mixed),
        };
    }
    if w >> 24 != 0x1e {
        return Err(Error::Unsupported);
    }
    // Bit 21 is set after excluding fixed-point conversions.
    if w & 0x7c00 == 0x4000 {
        let function = w >> 15 & 63;
        return match function {
            0..=3 | 8..=12 | 14..=15 => Ok(Unary),
            4 | 5 | 7 if function - 4 != ty => Ok(Unary),
            6 if ty == 1 => Ok(Bfcvt),
            16..=19 if ty < 2 => Ok(Unary),
            _ => Err(Error::Unsupported),
        };
    }
    match w & 0x0c00 {
        0x0400 => Ok(Conditional),
        0x0800 if (w >> 12 & 15) < BINARY.len() as u32 => Ok(Binary),
        0x0c00 => Ok(Select),
        _ if w & 0xfc07 == 0x2000 => Ok(Compare),
        _ if w & 0x1fe0 == 0x1000 => Ok(Immediate),
        _ => Err(Error::Unsupported),
    }
}

fn mixed(w: u32) -> crate::simd::mixed::Form {
    crate::simd::mixed::scalar(w).expect("validated mixed conversion")
}

fn selected(w: u32) -> Layout {
    classify(w).expect("validated scalar FP form")
}

#[inline(never)]
pub(super) fn brief(p: &Profile, w: u32) -> Result<Option<base::Head>> {
    Ok(Some(classify(w)?.head(p, w)?))
}

#[inline(never)]
pub(super) fn name(w: u32) -> &'static str {
    selected(w).name(w)
}

#[inline(never)]
pub(super) fn write_operands(w: u32, out: &mut [Operand<'_>; 5]) {
    selected(w).write_operands(w, out);
}

#[inline(never)]
pub(super) fn fill(i: &mut Instruction<'_>, w: u32) {
    selected(w).fill(i, w);
}

impl Layout {
    fn head(self, p: &Profile, w: u32) -> Result<base::Head> {
        let mask = match self {
            Fused => 0xffe0_8000,
            Fixed => 0xffff_0000,
            Compare => 0xffe0_fc1f,
            Immediate => 0xffe0_1fe0,
            Conditional => 0xffe0_0c10,
            Select => 0xffe0_0c00,
            Binary => 0xffe0_fc00,
            _ => 0xffff_fc00,
        };
        let code = w & mask;
        let modifiers = match self {
            Compare if w & 8 != 0 && w >> 16 & 31 != 0 => FP_SBZ,
            Conditional | Select => PRED | u64::from(w >> 12 & 15),
            _ => 0,
        };
        let available = match self {
            Mixed => crate::simd::mixed::scalar(w)
                .ok_or(Error::Unsupported)?
                .enabled(*p),
            _ => modifiers & FP_SBZ == 0 && enabled(*p, code),
        };
        Ok(base::Head::of(
            base::Kind::FpScalar,
            code,
            modifiers,
            Flow::Next,
            available,
        ))
    }

    fn name(self, w: u32) -> &'static str {
        match self {
            HighMove | Immediate => "fmov",
            Bfcvt => "bfcvt",
            Fjcvtzs => "fjcvtzs",
            Fused => FUSED[(w >> 20 & 2 | w >> 15 & 1) as usize],
            Fixed | Convert => match w >> 16 & 31 {
                6 | 7 => "fmov",
                key => CONVERT[key as usize],
            },
            Mixed => mixed(w).mnemonic(),
            Unary => UNARY[(w >> 15 & 63) as usize],
            Compare => {
                if w & 16 == 0 {
                    "fcmp"
                } else {
                    "fcmpe"
                }
            }
            Conditional => {
                if w & 16 == 0 {
                    "fccmp"
                } else {
                    "fccmpe"
                }
            }
            Select => "fcsel",
            Binary => BINARY[(w >> 12 & 15) as usize],
        }
    }

    fn write_operands(self, w: u32, out: &mut [Operand<'_>; 5]) {
        let ty = w >> 22 & 3;
        let view = [S, D, V2D, H][ty as usize];
        let (d, n, m) = (view.op(w), view.op(w >> 5), view.op(w >> 16));
        let x = w >> 31 != 0;
        let (first, second) = match self {
            Bfcvt => (H.op(w), S.op(w >> 5)),
            Fjcvtzs => (Reg((w & 31) as u16), n),
            Fused => {
                out[2] = m;
                out[3] = view.op(w >> 10);
                (d, n)
            }
            HighMove | Fixed | Convert => {
                let key = w >> 16 & 31;
                if matches!(self, Fixed) {
                    out[2] = Imm(u64::from(64 - (w >> 10 & 63)));
                } else if matches!(self, HighMove) {
                    out[2] = Imm(1);
                }
                if matches!(key, 2 | 3 | 7 | 15) {
                    (d, Reg(gp(w >> 5 & 31, x, false)))
                } else {
                    (Reg(gp(w & 31, x, false)), n)
                }
            }
            Mixed => {
                let (dst, src) = mixed(w).views();
                (dst.op(w), src.op(w >> 5))
            }
            Unary => match w >> 15 & 63 {
                f @ (4 | 5 | 7) => (scalar(f - 4).expect("validated FP conversion").op(w), n),
                _ => (d, n),
            },
            Compare => (n, if w & 8 != 0 { Imm(0) } else { m }),
            Immediate => (d, Imm(expand(w >> 13 & 255, ty))),
            Conditional => {
                out[2] = Imm(u64::from(w & 15));
                (n, m)
            }
            Select | Binary => {
                out[2] = m;
                (d, n)
            }
        };
        out[0] = first;
        out[1] = second;
    }

    fn fill(self, i: &mut Instruction<'_>, w: u32) {
        i.mnemonic = self.name(w);
        self.write_operands(w, &mut i.operands);
        if matches!(self, Conditional | Select) {
            pred(i, w >> 12 & 15);
        }
        let (reads, writes) = match self {
            HighMove => (2 | (w >> 16 & 1) as u8, 1),
            Fjcvtzs => {
                i.effects.written = ZF;
                i.effects.cleared = NF | CF | VF;
                (2, 1)
            }
            Fused => (14, 1),
            // FPRCVT may preserve the destination's high lanes.
            Mixed => (3, 1),
            Compare | Conditional => {
                i.effects.written = NZCV;
                (
                    if matches!(self, Compare) && w & 8 != 0 {
                        1
                    } else {
                        3
                    },
                    0,
                )
            }
            Immediate => (0, 1),
            // FCSEL always selects Vn for AL and NV, as CSEL does for Rn.
            Select => (if w >> 12 & 15 >= 14 { 2 } else { 6 }, 1),
            Binary => (6, 1),
            _ => (2, 1),
        };
        i.effects.reads = reads;
        i.effects.writes = writes;
    }
}

#[cfg(feature = "encode")]
pub(super) fn encode(i: &Instruction<'_>) -> Result<u32> {
    if let Some(form) = crate::simd::mixed::scalar(i.code) {
        return form.encode(i);
    }
    if i.modifiers & FP_SBZ != 0 {
        return Err(Error::Operand);
    }
    if !i.available || !enabled(i.profile, i.code) {
        return Err(Error::Profile);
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
