//! Architectural floating-point control names and operand masks.
use super::*;

/// Architectural floating-point control register selectors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum FpControl {
    /// Floating-Point Implementation Register (`$0`).
    Fir = 0,
    /// User-mode `Status.FR` read/clear alias (`$1`).
    Ufr = 1,
    /// User-mode `Status.FR` clear alias (`$4`).
    Unfr = 4,
    /// Release 6 `Config5.FRE` read/clear alias (`$5`).
    Fre = 5,
    /// Release 6 `Config5.FRE` clear alias (`$6`).
    Nfre = 6,
    /// Floating-Point Condition Codes Register (`$25`).
    Fccr = 25,
    /// Floating-Point Exceptions Register (`$26`).
    Fexr = 26,
    /// Floating-Point Enables Register (`$28`).
    Fenr = 28,
    /// Floating-Point Control and Status Register (`$31`).
    Fcsr = 31,
}
impl FpControl {
    /// Return the 5-bit architectural control register index.
    pub const fn index(self) -> u8 {
        self as u8
    }
    /// Control operands use IDs 136–167. The numeric assembler spelling
    /// uses the five-bit control number directly.
    pub const fn id(self) -> u16 {
        136 + self as u16
    }
    /// Return the lowercase architectural name of this control register.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Fir => "fir",
            Self::Ufr => "ufr",
            Self::Unfr => "unfr",
            Self::Fre => "fre",
            Self::Nfre => "nfre",
            Self::Fccr => "fccr",
            Self::Fexr => "fexr",
            Self::Fenr => "fenr",
            Self::Fcsr => "fcsr",
        }
    }
    pub(super) fn available(self, p: Profile, read: bool, rt: u32) -> bool {
        match self {
            Self::Fir => read,
            Self::Fccr => p.options & R6 == 0,
            Self::Fexr | Self::Fenr | Self::Fcsr => true,
            Self::Ufr => p.options & UFR != 0 && (read || rt == 0),
            Self::Unfr => p.options & UFR != 0 && !read && rt == 0,
            Self::Fre => p.options & FRE != 0 && (read || rt == 0),
            Self::Nfre => p.options & FRE != 0 && !read && rt == 0,
        }
    }
}

/// Return the architectural register encoded by a control operand ID.
/// Availability depends on revision, transfer direction and GPR.
pub const fn fp_control(id: u16) -> Option<FpControl> {
    use FpControl::*;
    Some(match id {
        136 => Fir,
        137 => Ufr,
        140 => Unfr,
        141 => Fre,
        142 => Nfre,
        161 => Fccr,
        162 => Fexr,
        164 => Fenr,
        167 => Fcsr,
        _ => return None,
    })
}

/// Bit n names architectural register n. The FPR masks include both
/// halves of an FR=0 pair. Control masks identify the explicit selector
/// and FCC masks include the condition bits accessible via FCCR or FCSR.
/// For implicit rounding and exception fields see [crate::fcsr::effects].
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct FpEffects {
    /// Bitmask of backing FPRs read.
    pub fpr_read: u32,
    /// Bitmask of backing FPRs written.
    pub fpr_written: u32,
    /// Bitmask of GPRs read (excluding `$0`).
    pub gpr_read: u32,
    /// Bitmask of GPRs written (excluding `$0`).
    pub gpr_written: u32,
    /// Bitmask of FPU control registers read.
    pub control_read: u32,
    /// Bitmask of FPU control registers written.
    pub control_written: u32,
    /// Bitmask of FCC selectors read.
    pub fcc_read: u8,
    /// Bitmask of FCC selectors written.
    pub fcc_written: u8,
}

/// Resolve backing registers for a decoded FP operation. The masks exclude
/// GPR zero. They describe the taken path for a conditional write.
pub fn fp_effects(i: &Instruction<'_>) -> Option<FpEffects> {
    if i.profile.target != Target::Mips {
        return None;
    }
    let mut effects = FpEffects {
        fcc_read: i.effects.read as u8,
        fcc_written: i.effects.written as u8,
        ..Default::default()
    };
    let mut found = i.mnemonic == "prefx";
    for (n, &op) in i.operands().iter().enumerate() {
        let (reads, writes, mask) = match op {
            Reg(r @ 1..=31) => (&mut effects.gpr_read, &mut effects.gpr_written, 1u32 << r),
            Reg(r @ 32..=127) => {
                let (view, k) = fp_register(r)?;
                found = true;
                let bits = if view == FpView::Pair { 3 } else { 1 };
                (&mut effects.fpr_read, &mut effects.fpr_written, bits << k)
            }
            Reg(128..=135) => {
                found = true;
                continue;
            }
            Reg(r @ 136..=167) => {
                let control = fp_control(r)?;
                found = true;
                (
                    &mut effects.control_read,
                    &mut effects.control_written,
                    1u32 << (control as u8),
                )
            }
            Mem(m) => {
                if (1..=31).contains(&m.base) {
                    effects.gpr_read |= 1 << m.base;
                }
                if m.scale != 0 && (1..=31).contains(&m.index) {
                    effects.gpr_read |= 1 << m.index;
                }
                continue;
            }
            _ => continue,
        };
        if i.effects.reads & 1 << n != 0 {
            *reads |= mask;
        }
        if i.effects.writes & 1 << n != 0 {
            *writes |= mask;
        }
    }
    found.then_some(effects)
}
