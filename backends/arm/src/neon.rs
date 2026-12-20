//! AArch32 Advanced SIMD register and immediate data processing.
//!
//! [Op] normalizes the T32 U bit to its A32 position. Its [Op::code]
//! retains the register width, element type, immediate encoding class and
//! operation. Operands hold actual values, including expanded constants,
//! lane numbers, byte offsets and rotations in degrees. [crate::simd::effects]
//! expands Q registers and table lists into masks over D0..D31.
use super::*;
use Shape::*;
use View::*;
mod arithmetic;
mod catalog;
pub use catalog::forms;
mod extension;
mod misc;
#[cfg(feature = "encode")]
mod pack;
#[cfg(feature = "format")]
mod print;
pub(crate) mod shift;
#[cfg(feature = "asm")]
pub use pack::{assemble, assemble_thumb};
#[cfg(feature = "format")]
pub(crate) use print::render;

/// Cumulative saturation in FPSCR. Distinct from integer APSR.Q.
pub const FPSCR_QC: u32 = 1 << 15;

/// Dn and Qn use different register IDs. Sn is the narrow FHM source view.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum View {
    /// 64-bit doubleword register view (`D0`–`D31`).
    D,
    /// 128-bit quadword register view (`Q0`–`Q15`).
    Q,
    /// 32-bit singleword scalar view (`S0`–`S31`).
    S,
}
impl View {
    /// Construct the Varcha register ID for register index `n`.
    pub fn reg(self, n: u8) -> Result<u16> {
        match self {
            D => FpView::D.reg(n),
            S => FpView::S.reg(n),
            Q if n < 16 => Ok(160 + u16::from(n)),
            Q => Err(Error::Operand),
        }
    }
    fn operand(self, field: u32) -> Result<Operand<'static>> {
        let n = match self {
            Q if field & 1 != 0 => return Err(Error::Invalid),
            Q => field >> 1,
            D => field,
            S => (field & 15) << 1 | field >> 4,
        };
        Ok(Reg(self.reg(n as u8)?))
    }
    fn vector(bit: bool) -> Self {
        if bit { Q } else { D }
    }
}

/// Common same-width integer operations, with element width in bits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Integer {
    /// Vector integer add.
    Add,
    /// Vector integer subtract.
    Sub,
    /// Vector integer multiply.
    Mul,
    /// Vector integer multiply-accumulate.
    Mla,
    /// Vector integer multiply-subtract.
    Mls,
    /// Vector integer compare equal.
    Eq,
    /// Vector integer bitwise test.
    Test,
}
impl Integer {
    /// Resolve the matching NEON form key.
    pub fn op(self, view: View, bits: u8) -> Result<Op> {
        let base = match self {
            Self::Add => 0xf2000800,
            Self::Sub => 0xf3000800,
            Self::Mul => 0xf2000910,
            Self::Mla => 0xf2000900,
            Self::Mls => 0xf3000900,
            Self::Eq => 0xf3000810,
            Self::Test => 0xf2000810,
        };
        if !matches!(bits, 8 | 16 | 32 | 64) || view == S {
            return Err(Error::Operand);
        }
        Op::from_code(base | ((bits.ilog2() - 3) << 20) | (u32::from(view == Q) << 6))
            .ok_or(Error::Operand)
    }
}

/// Select a canonical modified-immediate encoding. The value is an
/// expanded element, before any complement by VMVN or VBIC. For F32 pass
/// the low 32 IEEE bits. To retain an existing cmode use [Op::of] instead.
#[cfg(feature = "encode")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Constant {
    /// 8-bit immediate `VMOV`.
    Move8,
    /// 16-bit immediate `VMOV`.
    Move16,
    /// 32-bit immediate `VMOV`.
    Move32,
    /// 64-bit immediate `VMOV`.
    Move64,
    /// 32-bit floating-point immediate `VMOV`.
    Float32,
    /// 16-bit immediate `VMVN`.
    Invert16,
    /// 32-bit immediate `VMVN`.
    Invert32,
    /// 16-bit immediate `VORR`.
    Or16,
    /// 32-bit immediate `VORR`.
    Or32,
    /// 16-bit immediate `VBIC`.
    Clear16,
    /// 32-bit immediate `VBIC`.
    Clear32,
}
#[cfg(feature = "encode")]
impl Constant {
    /// Resolve the matching NEON form key.
    pub fn op(self, view: View, value: u64) -> Result<Op> {
        if view == S {
            return Err(Error::Operand);
        }
        let modes: &[u32] = match self {
            Self::Move8 | Self::Move64 => &[14],
            Self::Move16 | Self::Invert16 => &[8, 10],
            Self::Move32 | Self::Invert32 => &[0, 2, 4, 6, 12, 13],
            Self::Float32 => &[15],
            Self::Or16 | Self::Clear16 => &[9, 11],
            Self::Or32 | Self::Clear32 => &[1, 3, 5, 7],
        };
        let op = matches!(
            self,
            Self::Move64 | Self::Invert16 | Self::Invert32 | Self::Clear16 | Self::Clear32
        );
        for &mode in modes {
            let key =
                0xf280_0010 | (mode << 8) | (u32::from(view == Q) << 6) | (u32::from(op) << 5);
            if shift::compressed(key, value).is_ok() {
                return Ok(Op(key));
            }
        }
        Err(Error::Range)
    }
}

/// Checked form selector shared between ARM and Thumb.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Op(u32);
impl Op {
    /// Recover the form of a decoded vector data-processing instruction.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        Some(descriptor(i)?.op)
    }
    /// Resolve a canonical A32 or T32 form key, excluding operand fields.
    pub fn from_code(code: u32) -> Option<Self> {
        let w = normalize(code);
        let op = describe(w)?.op;
        (op.0 == w).then_some(op)
    }
    /// Return the canonical form ID for `p`'s execution state.
    pub const fn code(self, p: Profile) -> u32 {
        if p.mode == 16 && self.0 & 0xfe00_0000 == 0xf200_0000 {
            0xef00_0000 | (self.0 & 0x00ff_ffff) | (self.0 & 0x0100_0000) << 4
        } else {
            self.0
        }
    }
    /// Required option bits beyond A-profile Advanced SIMD.
    pub fn options(self) -> u64 {
        describe(self.0).map_or(0, |f| f.feature)
    }
    /// Whether this T32 form is permitted inside an IT block.
    pub fn allows_it(self) -> bool {
        describe(self.0).is_some_and(Form::allows_it)
    }
    /// Assembler mnemonic and suffix without predicate or alias substitution.
    pub fn spelling(self) -> (&'static str, &'static str) {
        let Some(f) = describe(self.0) else {
            return ("", "");
        };
        (f.name, f.suffix)
    }
}

const DM: u32 = 0x0040_f02f;
const DNM: u32 = DM | 0x000f_0080;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Lane {
    // M:Vm[3] addresses one of four 16-bit lanes in D0-D7.
    Half,
    // M addresses a 32-bit lane or pair in D0-D15.
    Word,
    // A complex F32 pair fills the entire Dm register.
    Full,
    // VFMAL with narrow Sn and Sm[Vm[3]].
    Single,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Rotation {
    Add,
    Mla,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Shape {
    Three,
    Reverse,
    Two,
    Zero,
    Table,
    Extract,
    Duplicate(u32),
    Modified,
    Shift { size: u32, right: bool },
    Maximum(u32),
    By(Lane),
    Rotate(Rotation),
    Complex(Lane),
}

#[derive(Clone, Copy)]
struct Form {
    op: Op,
    name: &'static str,
    suffix: &'static str,
    shape: Shape,
    views: [View; 3],
    reads: u8,
    writes: u8,
    feature: u64,
    saturate: bool,
    fp: bool,
    unpredicated: bool,
}
impl Form {
    fn three(w: u32, name: &'static str, suffix: &'static str, views: [View; 3]) -> Self {
        Self {
            op: Op(w & !DNM),
            name,
            suffix,
            shape: Three,
            views,
            reads: 6,
            writes: 1,
            feature: 0,
            saturate: false,
            fp: false,
            unpredicated: false,
        }
    }
    fn two(w: u32, name: &'static str, suffix: &'static str, views: [View; 2]) -> Self {
        let mut f = Self::three(w, name, suffix, [views[0], D, views[1]]);
        f.op = Op(w & !DM);
        f.shape = Two;
        f.reads = 2;
        f
    }
    fn accumulate(mut self, yes: bool) -> Self {
        self.reads |= u8::from(yes);
        self
    }
    fn saturated(mut self, yes: bool) -> Self {
        self.saturate = yes;
        self
    }
    fn needs(mut self, feature: u64) -> Self {
        self.feature = feature;
        self
    }
    fn floating(mut self, half: bool) -> Self {
        self.fp = true;
        if half {
            self.feature |= FP16
        }
        self
    }
    fn unconditional(mut self) -> Self {
        self.unpredicated = true;
        self
    }
    fn allows_it(self) -> bool {
        !self.unpredicated
            && (self.feature == 0 || self.feature == BF16 || matches!(self.shape, Shift { .. }))
    }
    fn enabled(self, p: Profile) -> bool {
        p.options & (NO_FP | NO_ASIMD | M_PROFILE) == 0
            && p.extensions_1 & R_SP_ONLY == 0
            && p.options & self.feature == self.feature
    }
}
const BITS: [&str; 4] = ["8", "16", "32", "64"];
const INT: [&str; 4] = ["i8", "i16", "i32", "i64"];
const SIGNED: [&str; 4] = ["s8", "s16", "s32", "s64"];
const UNSIGNED: [&str; 4] = ["u8", "u16", "u32", "u64"];
fn signed(u: bool, size: usize) -> &'static str {
    if u { UNSIGNED[size] } else { SIGNED[size] }
}
fn float(half: bool) -> &'static str {
    if half { "f16" } else { "f32" }
}
fn conversion(half: bool, u: bool, to_int: bool) -> &'static str {
    match (half, u, to_int) {
        (false, false, false) => "f32.s32",
        (false, true, false) => "f32.u32",
        (false, false, true) => "s32.f32",
        (false, true, true) => "u32.f32",
        (true, false, false) => "f16.s16",
        (true, true, false) => "f16.u16",
        (true, false, true) => "s16.f16",
        (true, true, true) => "u16.f16",
    }
}

fn normalize(w: u32) -> u32 {
    match w >> 24 {
        0xef | 0xff => 0xf200_0000 | (w & 0x00ff_ffff) | (w >> 4 & 0x0100_0000),
        _ => w,
    }
}
fn describe(w: u32) -> Option<Form> {
    match w >> 24 {
        0xf2 | 0xf3 => {
            if w & 0x0080_0000 == 0 {
                arithmetic::same(w)
            } else if w & 16 != 0 {
                shift::describe(w)
            } else if w & 0x0030_0000 == 0x0030_0000 {
                misc::describe(w)
            } else {
                arithmetic::mixed(w)
            }
        }
        0xfc..=0xfe => extension::describe(w),
        _ => None,
    }
}

fn descriptor(i: &Instruction<'_>) -> Option<Form> {
    if i.profile.target != Target::Arm
        || !matches!(i.profile.mode, 16 | 32)
        || i.profile.options & M_PROFILE != 0
    {
        return None;
    }
    let f = describe(normalize(i.code))?;
    (f.op.code(i.profile) == i.code).then_some(f)
}
pub(super) fn table(i: &Instruction<'_>) -> bool {
    descriptor(i).is_some_and(|f| f.shape == Table)
}
/// D-register result mask for architecturally arbitrary data. VSWP, VTRN,
/// VUZP and VZIP with identical operands have this behavior. The regular
/// [crate::simd::effects] masks still describe both explicit operands.
/// Returns None outside the AArch32 vector data-processing group.
pub fn undefined_registers(i: &Instruction<'_>) -> Option<u32> {
    let f = descriptor(i)?;
    if f.writes == 3 && i.operands[0] == i.operands[1] {
        return Some(simd::effects(i)?.vector_written);
    }
    Some(0)
}
pub(crate) fn immediate(i: &Instruction<'_>) -> Option<f64> {
    let f = descriptor(i)?;
    if f.shape != Modified || f.op.0 >> 8 & 15 != 15 {
        return None;
    }
    let Imm(bits) = i.operands[1] else {
        return None;
    };
    Some(f64::from_bits(a64::float::expand(
        a64::float::compress(bits, 0).ok()?,
        1,
    )))
}
pub(super) fn decode(i: &mut Instruction<'_>, w: u32) -> Option<Result<()>> {
    if i.profile.options & M_PROFILE != 0 {
        return None;
    }
    let word = match (i.profile.mode, w >> 24) {
        (32, 0xf2 | 0xf3) | (_, 0xfc..=0xfe) => w,
        (16, 0xef | 0xff) => normalize(w),
        _ => return None,
    };
    Some(unpack(i, word, describe(word)?))
}
#[cfg(feature = "encode")]
pub(super) fn encode(i: &Instruction<'_>) -> Option<Result<u32>> {
    Some(pack::word(i, descriptor(i)?))
}

fn unpack(i: &mut Instruction<'_>, w: u32, f: Form) -> Result<()> {
    if i.modifiers & IN_VPT != 0 || (i.modifiers & IN_IT != 0 && !f.allows_it()) {
        return Err(Error::Context);
    }
    let d = f.views[0].operand((w >> 12 & 15) | (w >> 18 & 16))?;
    let nfield = (w >> 16 & 15) | (w >> 3 & 16);
    let mfield = (w & 15) | (w >> 1 & 16);
    let n = || f.views[1].operand(nfield);
    let m = || f.views[2].operand(mfield);
    let mut operands = [Operand::None; 5];
    operands[0] = d;
    let number = |x: u32| Imm(u64::from(x));
    match f.shape {
        Three | Reverse | Rotate(_) | Extract => {
            operands[1] = n()?;
            operands[2] = m()?;
            match f.shape {
                Reverse => operands.swap(1, 2),
                Rotate(Rotation::Add) => operands[3] = number(90 + 180 * (w >> 24 & 1)),
                Rotate(Rotation::Mla) => operands[3] = number(90 * (w >> 23 & 3)),
                Extract => {
                    let bytes = w >> 8 & 15;
                    if bytes >= 8 && f.views[0] == D {
                        return Err(Error::Invalid);
                    }
                    operands[3] = number(bytes);
                }
                _ => {}
            }
        }
        Table => {
            let count = 1 + (w >> 8 & 3);
            if nfield + count > 32 {
                return Err(Error::Invalid);
            }
            operands[1] = n()?;
            operands[2] = number(count);
            operands[3] = m()?;
        }
        By(lane) | Complex(lane) => {
            let (field, index) = match lane {
                Lane::Half => (mfield & 7, mfield >> 3),
                Lane::Word => (mfield & 15, mfield >> 4),
                Lane::Full => (mfield, 0),
                Lane::Single => (mfield & 0x17, (mfield >> 3) & 1),
            };
            operands[1] = n()?;
            operands[2] = f.views[2].operand(field)?;
            operands[3] = number(index);
            if matches!(f.shape, Complex(_)) {
                operands[4] = number((w >> 20 & 3) * 90);
            }
        }
        Modified => {
            operands[1] = Imm(shift::expanded(
                w,
                (w & 15) | (w >> 12 & 0x70) | (w >> 17 & 0x80),
            ))
        }
        _ => {
            operands[1] = m()?;
            operands[2] = match f.shape {
                Zero => Imm(0),
                Maximum(size) => number(size),
                Shift { size, right } => {
                    let field = (w >> 16 & 63) & (size - 1);
                    number(if right { size - field } else { field })
                }
                Duplicate(size) => number((w >> 16 & 15) >> (size + 1)),
                _ => Operand::None,
            };
        }
    }
    set(
        i,
        f.op.code(i.profile),
        f.name,
        &operands,
        f.reads,
        f.writes,
    );
    i.available = f.enabled(i.profile);
    if f.saturate {
        i.effects.read |= FPSCR_QC;
        i.effects.written |= FPSCR_QC;
    }
    if f.fp {
        i.effects.read |= vfp::FPSCR_CONTROL | vfp::FPSCR_EXCEPTIONS;
        i.effects.written |= vfp::FPSCR_EXCEPTIONS;
    } else if f.feature == BF16 {
        // VDOT and VMMLA use FP controls without updating exception bits.
        i.effects.read |= vfp::FPSCR_CONTROL;
    }
    Ok(())
}
