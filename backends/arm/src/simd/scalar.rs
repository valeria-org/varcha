//! A64 scalar floating-point assembly and conditional data dependencies.
//! Use [super::reg] to build FP operands. See [super::mixed] for additional
//! vector operations and [crate::scalar64] for integer predicates.
use super::*;
use crate::a64::float;

pub(super) mod control;
pub use control::{FpcrRead, Status, fpsr, status, status_with_nzcv};

fn precision(view: FpView) -> Result<u32> {
    match view {
        FpView::H => Ok(3),
        FpView::S => Ok(0),
        FpView::D => Ok(1),
        _ => Err(Error::Operand),
    }
}

/// Convert an exactly representable FMOV immediate to a raw H, S or D
/// operand. No rounding takes place. Zero is not an imm8 encoding.
pub fn constant(view: FpView, value: f64) -> Result<Operand<'static>> {
    let ty = precision(view)?;
    let raw = float::compress(value.to_bits(), 1)?;
    Ok(Imm(float::expand(raw, ty)))
}

/// Data dependencies for a decoded or assembled A64 scalar FP operation.
/// Register masks identify the backing registers, independent of lane width.
/// The masks describe input values used to compute the architectural result.
/// They do not predict physical operand fetches, FP traps or timing.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Info {
    /// Backing V and general-purpose registers read and written.
    pub registers: super::Effects,
    /// The instruction's operand and flag effects, narrowed to the taken
    /// path of FCSEL, FCCMP or FCCMPE when the condition is resolved.
    pub effects: varcha_core::Effects,
    /// None for unconditional forms and unresolved predicates.
    pub condition_passed: Option<bool>,
}

/// Nominal dependencies. With no flags known, include both possible sources.
/// AL and NV always pass on A64.
pub fn info(i: &Instruction<'_>) -> Option<Info> {
    analyze(i, None)
}

/// Resolve the input dependencies of FCSEL and FCCMP/E with known NZCV.
/// N occupies bit 3 and V bit 0. Higher bits are invalid.
pub fn info_with_nzcv(i: &Instruction<'_>, nzcv: u8) -> Option<Info> {
    if nzcv > 15 {
        return None;
    }
    analyze(i, Some(nzcv))
}

fn analyze(i: &Instruction<'_>, nzcv: Option<u8>) -> Option<Info> {
    if i.profile.target != Target::Arm
        || i.profile.mode != 64
        || !matches!(i.code >> 24, 0x1e | 0x1f | 0x9e)
    {
        return None;
    }
    let mut out = Info {
        registers: super::effects(i)?,
        effects: i.effects,
        condition_passed: None,
    };
    match i.code & 0xff3f_ffff {
        0x1e20_0400 | 0x1e20_0410 | 0x1e20_0c00 => {
            let cc = condition(i)?;
            out.condition_passed = scalar64::condition_holds(cc, nzcv.unwrap_or(0))
                .filter(|_| cc >= 14 || nzcv.is_some());
            if let Some(passed) = out.condition_passed {
                if i.code & 0x800 != 0 {
                    let source = if passed { 1 } else { 2 };
                    let Reg(id) = i.operands[source] else {
                        return None;
                    };
                    out.effects.reads = 1 << source;
                    out.registers.vector_read = 1 << fp_register(id)?.1;
                } else if !passed {
                    // The false path installs NZCV directly. Neither input
                    // contributes to the result or a comparison exception.
                    let Imm(value @ 0..=15) = i.operands[2] else {
                        return None;
                    };
                    out.registers.vector_read = 0;
                    out.effects.reads = 0;
                    out.effects.written = 0;
                    out.effects.set = value as u32;
                    out.effects.cleared = NZCV ^ value as u32;
                }
            }
        }
        _ => {}
    }
    Some(out)
}

#[cfg(feature = "asm")]
fn view(arg: Operand<'_>) -> Result<FpView> {
    match arg {
        Reg(r) => fp_register(r).map(|p| p.0).ok_or(Error::Operand),
        _ => Err(Error::Operand),
    }
}

// Recognize the family before operand or profile checks. A short tuple
// or a profile without FP must not claim an unrelated mnemonic.
#[cfg(feature = "asm")]
pub(crate) fn recognizes(name: &str) -> bool {
    use float::{BINARY, CONVERT, FUSED, UNARY};
    let other = [
        "bfcvt", "fjcvtzs", "fcmp", "fcmpe", "fccmp", "fccmpe", "fcsel",
    ];
    !name.is_empty()
        && [UNARY.as_slice(), &BINARY, &CONVERT, &FUSED, &other]
            .into_iter()
            .flatten()
            .any(|s| name.eq_ignore_ascii_case(s))
}

#[cfg(feature = "asm")]
fn selector(name: &str, args: &[Operand<'_>]) -> Result<u32> {
    use FpView::*;
    use float::{BINARY, CONVERT, FUSED, UNARY};
    let &[d, n, ..] = args else {
        return Err(Error::Operand);
    };
    let is = |s: &str| name.eq_ignore_ascii_case(s);
    let lookup = |names: &[&str]| {
        names
            .iter()
            .position(|s| !s.is_empty() && is(s))
            .map(|k| k as u32)
    };
    let ty = |arg| Ok::<u32, Error>(precision(view(arg)?)? << 22);
    if is("fmov") {
        return match (d, n) {
            (Reg(32..=63), _) if view(n) == Ok(V2D) => Ok(0x9eae_0000),
            (_, Reg(32..=63)) if view(d) == Ok(V2D) => Ok(0x9eaf_0000),
            (Reg(r @ 0..=63), _) | (_, Reg(r @ 0..=63)) => {
                let to_fp = matches!(n, Reg(0..=63));
                let fp = if to_fp { d } else { n };
                let x = r >= 32;
                if !matches!((view(fp)?, x), (H, _) | (D, true) | (S, false)) {
                    return Err(Error::Operand);
                }
                Ok(0x1e26_0000 | u32::from(x) << 31 | ty(fp)? | u32::from(to_fp) << 16)
            }
            (_, Imm(_)) => Ok(0x1e20_1000 | ty(d)?),
            _ => Ok(0x1e20_4000 | ty(d)?),
        };
    }
    if is("fcvt") {
        if view(n)? == view(d)? {
            return Err(Error::Operand);
        }
        return Ok(0x1e22_4000 | ty(n)? | precision(view(d)?)? << 15);
    }
    if is("bfcvt") {
        return Ok(0x1e63_4000);
    }
    if is("fjcvtzs") {
        return Ok(0x1e7e_0000);
    }
    if let Some(key) = lookup(&CONVERT) {
        let to_fp = matches!(key, 2 | 3);
        let (gpr, fp) = if to_fp { (n, d) } else { (d, n) };
        let Reg(r @ 0..=63) = gpr else {
            // FEAT_FPRCVT converts between different widths in the FP
            // register bank. Its signedness and rounding fields differ.
            let views = (view(d)?, view(n)?);
            return mixed::forms()
                .find(|f| f.options() == FPRCVT && f.views() == views && is(f.mnemonic()))
                .map(|f| f.code())
                .ok_or(Error::Operand);
        };
        let fixed = args.len() == 3;
        if fixed && !matches!(key, 2 | 3 | 24 | 25) {
            return Err(Error::Operand);
        }
        return Ok(0x1e00_0000
            | u32::from(r >= 32) << 31
            | ty(fp)?
            | u32::from(!fixed) << 21
            | key << 16);
    }
    if is("fcmp") || is("fcmpe") {
        return Ok(0x1e20_2000
            | ty(d)?
            | u32::from(is("fcmpe")) << 4
            | u32::from(n == Imm(0)) << 3);
    }
    if is("fccmp") || is("fccmpe") {
        return Ok(0x1e20_0400 | ty(d)? | u32::from(is("fccmpe")) << 4);
    }
    if is("fcsel") {
        return Ok(0x1e20_0c00 | ty(d)?);
    }
    if let Some(key) = lookup(&BINARY) {
        return Ok(0x1e20_0800 | ty(d)? | key << 12);
    }
    if let Some(key) = lookup(&FUSED) {
        return Ok(0x1f00_0000 | ty(d)? | (key & 2) << 20 | (key & 1) << 15);
    }
    if let Some(key) = lookup(&UNARY) {
        if key >= 16 && view(d)? == H {
            return Err(Error::Operand);
        }
        return Ok(0x1e20_4000 | ty(d)? | key << 15);
    }
    Err(Error::Unsupported)
}

/// Select and assemble a scalar FP form using typed operands in printed
/// order. Names are ASCII case insensitive. Supply condition 0..=15 only
/// for FCSEL and FCCMP/E. Use [constant] for FMOV immediates, Imm(0)
/// for FCMP/E against zero, and V2D plus a trailing Imm(1) for high FMOV.
#[cfg(feature = "asm")]
pub fn assemble(
    p: Profile,
    ip: u64,
    name: &str,
    args: &[Operand<'_>],
    cc: Option<u8>,
) -> Result<Instruction<'static>> {
    validate(p, ip)?;
    if p.mode != 64 || p.options & NO_FP != 0 {
        return Err(Error::Profile);
    }
    if name.is_empty() {
        return Err(Error::Unsupported);
    }
    let code = selector(name, args)?;
    let predicated = matches!(code & 0xff3f_ffff, 0x1e20_0400 | 0x1e20_0410 | 0x1e20_0c00);
    if cc.is_some() != predicated || cc.is_some_and(|c| c >= 16) {
        return Err(Error::Operand);
    }
    let bits = cc.map_or(0, |c| PRED | u64::from(c));
    let op = Op { code, bits };
    let i = match super::assemble(p, ip, op, args) {
        Ok(i) => i,
        Err(Error::Unsupported) => return Err(Error::Profile),
        Err(e) => return Err(e),
    };
    if !name.eq_ignore_ascii_case(i.mnemonic) || condition(&i) != cc {
        return Err(Error::Operand);
    }
    Ok(i)
}
