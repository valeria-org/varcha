//! Standard EVEX map 0F. The APX interpretation of map 4 stays separate.
use super::*;
use forms::{Form, Slot};

/// Writemask selector k1–k7 in bits 16–18. Zero selects unmasked execution.
pub const MASK: u64 = 7 << 16;
/// Zeroing masking (EVEX.z) in bit 19: masked-off elements are cleared
/// rather than merged.
pub const ZEROING: u64 = 1 << 19;
/// Embedded broadcast (EVEX.b with a memory operand) in bit 20.
pub const BROADCAST: u64 = 1 << 20;
/// Embedded rounding or SAE in bits 21–23: a [`Rounding`] value, zero for
/// none.
pub const ROUNDING: u64 = 7 << 21;
pub(super) const DECORATORS: u64 = MASK | ZEROING | BROADCAST | ROUNDING;

/// Embedded rounding control of an EVEX register form, the value stored in
/// [`ROUNDING`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Rounding {
    /// Round to nearest even (`{rn-sae}`).
    Nearest = 1,
    /// Round toward negative infinity (`{rd-sae}`).
    Down = 2,
    /// Round toward positive infinity (`{ru-sae}`).
    Up = 3,
    /// Round toward zero (`{rz-sae}`).
    TowardZero = 4,
    /// Suppress all floating-point exceptions without changing rounding.
    Sae = 5,
}

/// EVEX mask and register/memory decorators. Embedded rounding implies SAE.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct EvexOptions {
    /// Writemask register k1 to k7, or zero for none.
    pub mask: u8,
    /// Zeroing instead of merging masking. Requires a mask.
    pub zeroing: bool,
    /// Embedded broadcast of the memory operand.
    pub broadcast: bool,
    /// Embedded rounding or SAE of a register form.
    pub rounding: Option<Rounding>,
}
impl EvexOptions {
    /// The decoder modifiers for these decorators, including [`EVEX`].
    /// Returns [`Error::Operand`] for a mask above 7, zeroing without a
    /// mask, or broadcast together with rounding.
    pub fn modifiers(self) -> Result<u64> {
        if self.mask > 7
            || (self.mask == 0 && self.zeroing)
            || (self.broadcast && self.rounding.is_some())
        {
            return Err(Error::Operand);
        }
        Ok(EVEX
            | (u64::from(self.mask) << 16)
            | if self.zeroing { ZEROING } else { 0 }
            | if self.broadcast { BROADCAST } else { 0 }
            | (u64::from(self.rounding.map_or(0, |v| v as u8)) << 21))
    }
}
/// Returns None for legacy, VEX, APX, or an uninterpretable decorator bit pattern.
/// A structural record can expose the reserved combination of zeroing and
/// mask zero. Its `modifiers()` method still rejects that combination.
pub fn evex_options(i: &Instruction<'_>) -> Option<EvexOptions> {
    let m = i.modifiers;
    if m & EVEX == 0 || !vector::vex(forms::key(i.code)) {
        return None;
    }
    let rounding = match rc(m) {
        0 => None,
        1 => Some(Rounding::Nearest),
        2 => Some(Rounding::Down),
        3 => Some(Rounding::Up),
        4 => Some(Rounding::TowardZero),
        5 => Some(Rounding::Sae),
        _ => return None,
    };
    let opts = EvexOptions {
        mask: ((m & MASK) >> 16) as u8,
        zeroing: m & ZEROING != 0,
        broadcast: m & BROADCAST != 0,
        rounding,
    };
    if m & INVALID_ENCODING == 0 || !opts.zeroing || opts.mask != 0 {
        opts.modifiers().ok()?;
    } else {
        EvexOptions {
            zeroing: false,
            ..opts
        }
        .modifiers()
        .ok()?;
    }
    Some(opts)
}

pub(super) const fn rc(mods: u64) -> u8 {
    ((mods & ROUNDING) >> 21) as u8
}

// W-ignored encodings canonicalize to W0. Forms with the same mnemonic or
// operand count can still have distinct W-dependent names or tuple widths.
const fn wig(b: u8, pp: u8) -> bool {
    matches!((b,pp),(0x60|0x61|0x63..=0x65|0x67..=0x69|0x74|0x75|0xd1|0xd5|0xd8..=0xda|0xdc..=0xde|
        0xe0|0xe1|0xe3..=0xe5|0xe8..=0xea|0xec..=0xee|0xf1|0xf5|0xf6|0xf8|0xf9|0xfc|0xfd,1)
        |(0x70,2|3))
}
pub(super) const fn group(b: u8, pp: u8, w: bool) -> u8 {
    8 | pp | if w && !wig(b, pp) { 4 } else { 0 }
}

// Standard map 0F only. Both callers have resolved the map and group.
pub(super) fn requires(b: u8, group: u8, size: u8) -> u64 {
    let pp = group & 3;
    let mut features = AVX512F;
    if size < 64 && !vector::scalar_0f(b, pp) {
        features |= AVX512VL
    }
    if wig(b, pp) || b == 0x6b || (matches!(b, 0x6f | 0x7f) && pp == 3) {
        features |= AVX512BW
    }
    if matches!(b, 0x54..=0x57) || (group & 4 != 0 && matches!((b, pp), (0x5b, 0) | (0xe6, 2))) {
        features |= AVX512DQ
    }
    features
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Exceptions {
    None,
    IgnoreAt512,
    Sae,
    Round,
}
pub(super) const fn exceptions(b: u8, pp: u8, w: bool) -> Exceptions {
    match (b, pp) {
        // VCVTDQ2PD converts i32 exactly. Only the W1 (i64) form
        // VCVTQQ2PD offers embedded rounding in the instruction table.
        (0xe6, 2) if !w => Exceptions::IgnoreAt512,
        (0x2e | 0x2f | 0x5d | 0x5f, _) | (0x5a, 0 | 2) | (0x5b, 2) | (0xe6, 1) => Exceptions::Sae,
        (0x51 | 0x58..=0x5c | 0x5e | 0xe6, _) => Exceptions::Round,
        _ => Exceptions::None,
    }
}
fn can_broadcast(b: u8, pp: u8) -> bool {
    matches!((b,pp),(0x14|0x15|0x51|0x54..=0x5a|0x5c..=0x5f,0|1)
        |(0x5b|0xe6,_)|(0x62|0x66|0x6a..=0x6d|0x70|0x76|0xd4|0xdb|0xdf|0xeb|0xef|0xf4|0xfa|0xfb|0xfe,1))
}
pub(super) const fn mask_result(b: u8) -> bool {
    matches!(b,0x64..=0x66|0x74..=0x76)
}

/// Interpret LL and b together with ModRM.mod. With a register, b selects
/// embedded rounding or SAE. With memory it selects element broadcast.
pub(super) fn length(b: u8, pp: u8, w: bool, p2: u8, register: bool, mods: &mut u64) -> Result<u8> {
    let ll = (p2 >> 5) & 3;
    let scalar = vector::scalar_0f(b, pp);
    if matches!(b, 0x2e | 0x2f) && pp >= 2 && ll != 0 {
        return Err(Error::Invalid);
    }
    if p2 & 0x10 != 0 {
        if register {
            let code = match exceptions(b, pp, w) {
                Exceptions::None => return Err(Error::Invalid),
                // Intel XED fixes the vector length for this alternate
                // encoding. Preserve b/LL in the source span for replay.
                Exceptions::IgnoreAt512 => return Ok(64),
                Exceptions::Sae => 5,
                Exceptions::Round => ll + 1,
            };
            *mods |= u64::from(code) << 21;
            return Ok(if scalar { 16 } else { 64 });
        }
        *mods |= BROADCAST;
    }
    if ll == 3 {
        return Err(Error::Invalid);
    }
    Ok(if scalar { 16 } else { 16 << ll })
}

pub(super) fn validate(f: Form, mods: u64) -> Result<()> {
    validate_fields(f.op, f.g, f.size, mods)
}

pub(super) fn validate_fields(op: u16, g: u8, size: u8, mods: u64) -> Result<()> {
    let b = op as u8;
    let pp = g & 3;
    if mods & EVEX == 0
        || mods & (NF | NDD | REX2 | LOCK) != 0
        || mods & ZEROING != 0 && mods & MASK == 0
        || mods & ZEROING != 0 && mask_result(b)
        || mods & MASK != 0 && matches!(b, 0x2e | 0x2f | 0xf6)
        || mods & BROADCAST != 0 && !can_broadcast(b, pp)
    {
        return Err(Error::Invalid);
    }
    let ctrl = rc(mods);
    if ctrl != 0
        && (mods & BROADCAST != 0
            || (!vector::scalar(op, pp) && size != 64)
            || !matches!(
                (exceptions(b, pp, g & 4 != 0), ctrl),
                (Exceptions::Sae, 5) | (Exceptions::Round, 1..=4)
            ))
    {
        return Err(Error::Invalid);
    }
    Ok(())
}

pub(super) fn check_memory(ops: &[Operand<'_>], mods: u64) -> Result<()> {
    let mem = ops.iter().any(|a| matches!(a, Operand::Mem(_)));
    if (mods & BROADCAST != 0 && !mem)
        || (mods & ROUNDING != 0 && mem)
        || (mods & ZEROING != 0 && matches!(ops.first(), Some(Operand::Mem(_))))
    {
        return Err(Error::Invalid);
    }
    Ok(())
}

/// Byte width of the actual memory access and the compressed disp8 multiplier.
pub(super) fn tuple(f: Form, n: u8, mods: u64) -> u8 {
    let pp = f.g & 3;
    if f.g == 6 {
        return 4;
    }
    if mods & BROADCAST != 0 || vector::scalar(f.op, pp) {
        if f.g & 4 != 0 { 8 } else { 4 }
    } else if vector::widens(f.op as u8, pp) && f.g & 4 == 0 {
        f.size / 2
    } else {
        n
    }
}

pub(super) const fn form(op: u16, g: u8, size: u8) -> Result<Form> {
    use Slot::*;
    let b = op as u8;
    let pp = g & 3;
    let w = g & 4 != 0;
    if !matches!(size, 16 | 32 | 64) || group(b, pp, w) != g {
        return Err(Error::Operand);
    }
    let mut f = Form {
        op,
        g,
        subop: 0,
        size,
        name: "",
        slots: [Reg(size), VSource, Rm(size)],
    };
    let short = if size == 64 { 32 } else { 16 };
    match (b, pp, w) {
        (0x2e | 0x2f, 2, false) | (0x2e | 0x2f, 3, true) => {
            f.name = match (b, w) {
                (0x2e, false) => "vucomxss",
                (0x2e, true) => "vucomxsd",
                (_, false) => "vcomxss",
                (_, true) => "vcomxsd",
            };
            f.slots = [Reg(16), Rm(16), Empty];
        }
        (0x6f | 0x7f, 1..=3, _) => {
            f.name = match (pp, w) {
                (1, false) => "vmovdqa32",
                (1, true) => "vmovdqa64",
                (2, false) => "vmovdqu32",
                (2, true) => "vmovdqu64",
                (3, false) => "vmovdqu8",
                _ => "vmovdqu16",
            };
            f.slots = if b == 0x6f {
                [Reg(size), Rm(size), Empty]
            } else {
                [Rm(size), Reg(size), Empty]
            };
        }
        (0xdb, 1, _) => f.name = if w { "vpandq" } else { "vpandd" },
        (0xdf, 1, _) => f.name = if w { "vpandnq" } else { "vpandnd" },
        (0xeb, 1, _) => f.name = if w { "vporq" } else { "vpord" },
        (0xef, 1, _) => f.name = if w { "vpxorq" } else { "vpxord" },
        (0xe2, 1, true) => {
            f.name = "vpsraq";
            f.slots[2] = Rm(16)
        }
        (0x5b, 0, true) => {
            f.name = "vcvtqq2ps";
            f.slots = [Reg(short), Rm(size), Empty]
        }
        (0xe6, 2, true) => {
            f.name = "vcvtqq2pd";
            f.slots = [Reg(size), Rm(size), Empty]
        }
        (0x63, 1, false) => f.name = "vpacksswb",
        _ => {
            let supported = match (b, pp) {
                (0x14 | 0x15 | 0x28 | 0x29 | 0x2e | 0x2f | 0x54..=0x57, 0 | 1)
                | (0x10 | 0x11 | 0x51 | 0x58..=0x5a | 0x5c..=0x5f, _) => w == (pp & 1 != 0),
                (0x5b, 0..=2)
                | (0xe6, 2)
                | (0x62 | 0x66 | 0x6a | 0x6b | 0x70 | 0x76 | 0xd2 | 0xe2 | 0xf2 | 0xfa | 0xfe, 1) => {
                    !w
                }
                (0xe6, 1 | 3) | (0x6c | 0x6d | 0xd3 | 0xd4 | 0xf3 | 0xf4 | 0xfb, 1) => w,
                _ => wig(b, pp),
            };
            if !supported {
                return Err(Error::Unsupported);
            }
            f = match vector::basic_recipe(op, pp, size, true) {
                Ok(f) => f,
                Err(e) => return Err(e),
            };
            f.g = g;
            if mask_result(b) {
                f.slots[0] = Mask;
            } else if vector::widens(b, pp) {
                f.slots = [Reg(size), Rm(short), Empty]
            } else if matches!((b, pp), (0x5a, 1) | (0xe6, 1 | 3)) {
                f.slots = [Reg(short), Rm(size), Empty]
            }
        }
    }
    Ok(f)
}
