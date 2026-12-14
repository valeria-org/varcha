use super::*;

/// MVEX register lane permutation within each group of four elements.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Swizzle {
    /// No permutation (SSS = 0). Printed without a decorator.
    Dcba,
    /// Swap adjacent elements, `{cdab}`.
    Cdab,
    /// Swap adjacent pairs, `{badc}`.
    Badc,
    /// The `{dacb}` permutation.
    Dacb,
    /// Broadcast element a, `{aaaa}`.
    Aaaa,
    /// Broadcast element b, `{bbbb}`.
    Bbbb,
    /// Broadcast element c, `{cccc}`.
    Cccc,
    /// Broadcast element d, `{dddd}`.
    Dddd,
}
/// MVEX transform on a memory operand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Conversion {
    /// No conversion (SSS = 0). Printed without a decorator.
    Identity,
    /// Broadcast one element, `{1to16}` or `{1to8}` for 64-bit elements.
    BroadcastOne,
    /// Broadcast four elements, `{4to16}` or `{4to8}` for 64-bit elements.
    BroadcastFour,
    /// 16-bit floating-point memory elements, `{float16}`.
    Float16,
    /// Unsigned byte memory elements, `{uint8}`.
    Uint8,
    /// Signed byte memory elements, `{sint8}`.
    Sint8,
    /// Unsigned word memory elements, `{uint16}`.
    Uint16,
    /// Signed word memory elements, `{sint16}`.
    Sint16,
}
/// The exception bit is independent of the rounding mode on Knights Corner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum MvexRounding {
    /// Round to nearest even, `{rn}`.
    Nearest,
    /// Round toward negative infinity, `{rd}`.
    Down,
    /// Round toward positive infinity, `{ru}`.
    Up,
    /// Round toward zero, `{rz}`.
    TowardZero,
}

/// The operation selected by the MVEX SSS field, which depends on the operand kind.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MvexTransform {
    /// No transform (SSS = 0). The default.
    #[default]
    Identity,
    /// A conversion or broadcast of the memory operand.
    Memory(Conversion),
    /// A swizzle of the register source.
    Register(Swizzle),
    /// Register form with the E bit set: embedded rounding and exception control.
    Control {
        /// Rounding mode, on forms that accept a rounding override.
        rounding: Option<MvexRounding>,
        /// Suppress all exceptions.
        sae: bool,
    },
}

/// The MVEX decorators of one instruction: writemask, eviction hint and transform.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MvexOptions {
    /// 0 is unmasked. Vector memory operations with VSIB require k1..k7.
    pub mask: u8,
    /// The E bit on a memory operand: the eviction hint, printed `{eh}`.
    pub eviction: bool,
    /// The SSS transform.
    pub transform: MvexTransform,
}

impl MvexOptions {
    #[cfg(feature = "encode")]
    pub(super) fn encode(self, k: KncForm, mem: bool, control: Control) -> Result<u64> {
        if self.mask > 7
            || !k.is_mvex() && self != Self::default()
            || k.ignores_mask() && self.mask != 0
            || self.eviction && (!mem || !k.eviction())
        {
            return Err(Error::Operand);
        }
        let mut mods = u64::from(self.mask) << 16;
        if self.eviction {
            mods |= E;
        }
        let s = match self.transform {
            MvexTransform::Identity => 0,
            MvexTransform::Memory(c) if mem => c as u8,
            MvexTransform::Register(s) if !mem => s as u8,
            MvexTransform::Control { rounding, sae } if !mem => {
                if (control == Round) != rounding.is_some()
                    || sae && !matches!(control, Round | Sae)
                {
                    return Err(Error::Operand);
                }
                mods |= E;
                rounding.map_or(0, |r| r as u8) | u8::from(sae) << 2
            }
            _ => return Err(Error::Operand),
        };
        Ok(mods | (u64::from(s) << 40))
    }
    #[cfg(feature = "format")]
    pub(crate) fn decorator(self, wide: bool) -> &'static str {
        match self.transform {
            MvexTransform::Memory(Conversion::BroadcastOne) if wide => "{1to8}",
            MvexTransform::Memory(Conversion::BroadcastFour) if wide => "{4to8}",
            MvexTransform::Memory(c) => [
                "",
                "{1to16}",
                "{4to16}",
                "{float16}",
                "{uint8}",
                "{sint8}",
                "{uint16}",
                "{sint16}",
            ][c as usize],
            MvexTransform::Register(s) => [
                "", "{cdab}", "{badc}", "{dacb}", "{aaaa}", "{bbbb}", "{cccc}", "{dddd}",
            ][s as usize],
            MvexTransform::Control {
                rounding: Some(r),
                sae,
            } => [
                "{rn}", "{rd}", "{ru}", "{rz}", "{rn-sae}", "{rd-sae}", "{ru-sae}", "{rz-sae}",
            ][r as usize + 4 * usize::from(sae)],
            MvexTransform::Control {
                rounding: None,
                sae: true,
            } => "{sae}",
            _ => "",
        }
    }
}

/// Return operand-specific MVEX options. Structural records retain reserved
/// values in the instruction modifiers even when a control is ignored.
pub fn mvex_options(i: &Instruction<'_>) -> Option<MvexOptions> {
    let k = knc_form(i)?;
    if !k.is_mvex() {
        return None;
    }
    let s = sss(i.modifiers);
    let e = i.modifiers & E != 0;
    let mem = memory(i.operands());
    let transform = if !mem && e {
        let control = k.recipe()?.round;
        use MvexRounding::*;
        MvexTransform::Control {
            rounding: (control == Round).then_some([Nearest, Down, Up, TowardZero][s & 3]),
            sae: matches!(control, Sae | Round) && s & 4 != 0,
        }
    } else if s == 0 {
        MvexTransform::Identity
    } else if mem {
        use Conversion::*;
        MvexTransform::Memory(
            [
                Identity,
                BroadcastOne,
                BroadcastFour,
                Float16,
                Uint8,
                Sint8,
                Uint16,
                Sint16,
            ][s],
        )
    } else {
        use Swizzle::*;
        MvexTransform::Register([Dcba, Cdab, Badc, Dacb, Aaaa, Bbbb, Cccc, Dddd][s])
    };
    Some(MvexOptions {
        mask: ((i.modifiers & MASK) >> 16) as u8,
        eviction: e && mem,
        transform,
    })
}
