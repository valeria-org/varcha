//! Fixed-width Advanced SIMD selectors. Arrangement and mnemonic choose a
//! candidate, then the existing family constructor checks the entire request.
use super::*;
use FpView::*;
mod data;
mod products;

fn view(op: Operand<'_>) -> Option<FpView> {
    let Reg(id) = op else { return None };
    fp_register(id).map(|pair| pair.0)
}

#[derive(Clone, Copy)]
struct Shape {
    size: u32,
    q: u32,
    scalar: bool,
}

impl Shape {
    fn new(v: FpView) -> Self {
        Self {
            size: v.element_bits().ilog2() - 3,
            q: u32::from(v.element_bits() * v.lanes() == 128) << 30,
            scalar: matches!(v, B | H | S | D),
        }
    }
    fn class(self) -> u32 {
        if self.scalar { 0x5000_0000 } else { self.q }
    }
    fn lane(self) -> u32 {
        1 << (16 + self.size)
    }
}

fn make(
    p: Profile,
    ip: u64,
    name: &str,
    code: u32,
    args: &[Operand<'_>],
) -> Result<Instruction<'static>> {
    match simd::assemble(p, ip, simd::Op::from_code(code), args) {
        Ok(i) if i.mnemonic == name => Ok(i),
        // Some arrangements have no instruction in the selected family.
        Ok(_) | Err(Error::Invalid | Error::Unsupported) => Err(Error::Operand),
        Err(e) => Err(e),
    }
}

/// The byte, LSL or MSL amount and MSL choice that give a shifted
/// immediate, for 32-bit (`word`) or 16-bit elements. MSL shifts in ones
/// and applies only to MOVI and MVNI on 32-bit elements. At most one
/// encoding gives a value above 255: LSL leaves the low byte clear and MSL
/// sets it.
fn shifted(value: u64, word: bool, msl: bool) -> Option<(u64, u64, bool)> {
    let amounts: &[u64] = if word { &[8, 16, 24] } else { &[8] };
    for &s in amounts {
        if value >> s <= 255 && value & ((1 << s) - 1) == 0 {
            return Some((value >> s, s, false));
        }
    }
    for s in [8, 16] {
        let ones = (1 << s) - 1;
        if word && msl && value >> s <= 255 && value & ones == ones {
            return Some((value >> s, s, true));
        }
    }
    None
}

fn modified(
    p: Profile,
    ip: u64,
    name: &str,
    args: &[Operand<'_>],
    dst: FpView,
) -> Result<Instruction<'static>> {
    let [d, value @ Imm(_), rest @ ..] = args else {
        return Err(Error::Operand);
    };
    let q = Shape::new(dst).q;
    let base = match name {
        "movi" if matches!(dst, V8B | V16B) => 0x0f00_e400,
        "movi" if matches!(dst, D | V2D) => 0x2f00_e400,
        "fmov" => match dst {
            V4H | V8H => 0x0f00_fc00,
            V2S | V4S => 0x0f00_f400,
            V2D => 0x2f00_f400,
            _ => return Err(Error::Operand),
        },
        _ => {
            let mode = match dst {
                V4H | V8H => 0x8000,
                V2S | V4S => 0,
                _ => return Err(Error::Operand),
            };
            let op = u32::from(matches!(name, "mvni" | "bic")) << 29;
            let logical = matches!(name, "orr" | "bic");
            let code = 0x0f00_0400 | q | op | mode | (u32::from(logical) << 12);
            // A single immediate above 255 is the shifted value, before the
            // inversion of MVNI and BIC. It identifies one LSL or MSL form.
            if let ([], Imm(v @ 256..)) = (rest, value) {
                let (byte, shift, msl) = shifted(*v, mode == 0, !logical).ok_or(Error::Range)?;
                let code = if msl { code | 0xc000 } else { code };
                return make(p, ip, name, code, &[*d, Imm(byte), Imm(shift)]);
            }
            let shift = match rest {
                [] => 0,
                [Imm(n)] => *n,
                _ => return Err(Error::Operand),
            };
            let fields = [*d, *value, Imm(shift)];
            let result = make(p, ip, name, code, &fields)?;
            if !logical && mode == 0 && matches!(shift, 8 | 16) {
                // Both LSL and MSL take these operands but produce distinct
                // constants. Only the exact form identifies the operation.
                make(p, ip, name, code | 0xc000, &fields)?;
                return Err(Error::Context);
            }
            return Ok(result);
        }
    };
    make(p, ip, name, base | q, args)
}

fn copies(
    p: Profile,
    ip: u64,
    name: &str,
    args: &[Operand<'_>],
    d: FpView,
) -> Result<Instruction<'static>> {
    let shape = Shape::new(d);
    let code = match (name, args) {
        ("mov", [dst, src @ Reg(_)]) => {
            return make(p, ip, "orr", 0x0ea0_1c00 | shape.q, &[*dst, *src, *src]);
        }
        ("mov" | "dup", [_, Reg(_), Imm(_)]) if shape.scalar => 0x5e00_0400,
        ("dup", [_, Reg(_), Imm(_)]) => 0x0e00_0400 | shape.q,
        ("dup", [_, Reg(_)]) => 0x0e00_0c00 | shape.q,
        ("mov" | "ins", [_, Reg(_), Imm(_)]) => 0x4e00_1c00,
        ("mov" | "ins", [_, Reg(_), Imm(_), Imm(_)]) => 0x6e00_0400,
        _ => return Err(Error::Operand),
    };
    let base = if name == "mov" {
        if shape.scalar { "dup" } else { "ins" }
    } else {
        name
    };
    make(p, ip, base, code | shape.lane(), args)
}

fn extract(
    p: Profile,
    ip: u64,
    name: &str,
    args: &[Operand<'_>],
    src: FpView,
) -> Result<Instruction<'static>> {
    let [Reg(d @ 0..=63), _, Imm(_)] = args else {
        return Err(Error::Operand);
    };
    let base = match name {
        "mov" if matches!(src, V4S | V2D) => "umov",
        "smov" | "umov" => name,
        _ => return Err(Error::Operand),
    };
    let op = if base == "smov" {
        0x0e00_2c00
    } else {
        0x0e00_3c00
    };
    make(
        p,
        ip,
        base,
        op | (u32::from(*d >= 32) << 30) | Shape::new(src).lane(),
        args,
    )
}

fn lowercase<'a>(name: &str, lower: &'a mut [u8; 10]) -> Option<&'a str> {
    let key = lower.get_mut(..name.len())?;
    key.copy_from_slice(name.as_bytes());
    key.make_ascii_lowercase();
    core::str::from_utf8(key).ok()
}

// A bad operand class or arity may prevent routing to a SIMD constructor.
// Only after other families decline the name, distinguish it from a typo.
/// Offset form ID of an LD1–LD4, LD1R–LD4R or ST1–ST4 structure transfer,
/// selected from the first register view and list length. The caller sets
/// the post-index bit.
pub(super) fn structure(name: &str, args: &[Operand<'_>]) -> Option<u32> {
    let mut lower = [0; 10];
    let key = lowercase(name, &mut lower)?;
    let [d, Imm(_), Mem(_), ..] = args else {
        return None;
    };
    data::structure(key, Shape::new(view(*d)?), args)
}

pub(super) fn known(name: &str) -> bool {
    let mut lower = [0; 10];
    let Some(key) = lowercase(name, &mut lower) else {
        return false;
    };
    matches!(
        key,
        "ins" | "dup" | "smov" | "umov" | "movi" | "mvni" | "sxtl" | "uxtl" | "sxtl2" | "uxtl2"
    ) || data::known(key)
        || simd::mixed::forms().any(|f| f.mnemonic() == key)
}

pub(super) fn select(
    p: Profile,
    ip: u64,
    name: &str,
    args: &[Operand<'_>],
    cc: Option<u8>,
) -> Result<Option<Instruction<'static>>> {
    let &[d, n, ..] = args else { return Ok(None) };
    let dst = view(d);
    // Keep integer and scalar FP selection independent of the SIMD tables.
    // In particular, high-lane FMOV uses Vn.D[1] and a GPR in either order.
    if dst.is_none() && view(n).is_none() {
        return Ok(None);
    }
    let mut lower = [0; 10];
    let Some(key) = lowercase(name, &mut lower) else {
        return Ok(None);
    };
    let reject_condition = || {
        if cc.is_some() {
            Err(Error::Operand)
        } else {
            Ok(())
        }
    };
    let Some(v) = dst else {
        if matches!(key, "mov" | "smov" | "umov")
            && let Some(src) = view(n)
        {
            reject_condition()?;
            return extract(p, ip, key, args, src).map(Some);
        }
        return Ok(None);
    };
    let shape = Shape::new(v);
    // Equal-width scalar SIMD conversions use H/H, S/S or D/D.
    // Different widths can select FEAT_FPRCVT in the scalar FP family.
    let fixed_conversion = view(n) == Some(v)
        && matches!(
            key,
            "scvtf"
                | "ucvtf"
                | "fcvtns"
                | "fcvtnu"
                | "fcvtms"
                | "fcvtmu"
                | "fcvtas"
                | "fcvtau"
                | "fcvtps"
                | "fcvtpu"
                | "fcvtzs"
                | "fcvtzu"
        );
    let indexed = args.len() == 4 && matches!(key, "fmul" | "fmulx" | "fmla" | "fmls");
    if (shape.scalar && simd::scalar::recognizes(key) && !fixed_conversion && !indexed)
        || (key == "fmov" && !matches!(n, Imm(_)))
    {
        return Ok(None);
    }
    match key {
        "mov" | "dup" | "ins" => {
            reject_condition()?;
            copies(p, ip, key, args, v).map(Some)
        }
        "movi" | "mvni" | "fmov" | "orr" | "bic" if matches!(n, Imm(_)) => {
            reject_condition()?;
            modified(p, ip, key, args, v).map(Some)
        }
        "sxtl" | "sxtl2" | "uxtl" | "uxtl2" => {
            reject_condition()?;
            if args.len() != 2 {
                return Err(Error::Operand);
            }
            let base = match key {
                "sxtl" => "sshll",
                "sxtl2" => "sshll2",
                "uxtl" => "ushll",
                _ => "ushll2",
            };
            let source = Shape::new(view(n).ok_or(Error::Operand)?);
            let code = data::shift(base, source).ok_or(Error::Operand)?;
            make(p, ip, base, code, &[d, n, Imm(0)]).map(Some)
        }
        _ => {
            let base = if key == "mvn" { "not" } else { key };
            if let Some(code) = data::code(base, args, shape).or_else(|| mixed(base, args, v)) {
                reject_condition()?;
                make(p, ip, base, code, args).map(Some)
            } else {
                Ok(None)
            }
        }
    }
}

// Mixed precision has its own catalog. A lookup's trailing segment is
// independent of whether the operation is an indexed multiply.
fn mixed(name: &str, args: &[Operand<'_>], dst: FpView) -> Option<u32> {
    let src = view(args[1])?;
    if !matches!(name.as_bytes().first(), Some(b'f' | b'l' | b'b')) {
        return None;
    }
    simd::mixed::forms()
        .find(|f| {
            f.mnemonic() == name
                && f.views() == (dst, src)
                && matches!(f.shape(), simd::mixed::Shape::Indexed { .. }) == (args.len() == 4)
        })
        .map(|f| f.code())
}
