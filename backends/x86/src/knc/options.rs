use super::*;

/// MVEX register lane permutation within each group of four elements.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Swizzle {
    Dcba,
    Cdab,
    Badc,
    Dacb,
    Aaaa,
    Bbbb,
    Cccc,
    Dddd,
}
/// MVEX transform on a memory operand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Conversion {
    Identity,
    BroadcastOne,
    BroadcastFour,
    Float16,
    Uint8,
    Sint8,
    Uint16,
    Sint16,
}
/// The exception bit is independent of the rounding mode on Knights Corner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum MvexRounding {
    Nearest,
    Down,
    Up,
    TowardZero,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MvexTransform {
    #[default]
    Identity,
    Memory(Conversion),
    Register(Swizzle),
    Control {
        rounding: Option<MvexRounding>,
        sae: bool,
    },
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MvexOptions {
    /// 0 is unmasked. Vector memory operations with VSIB require k1..k7.
    pub mask: u8,
    pub eviction: bool,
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
