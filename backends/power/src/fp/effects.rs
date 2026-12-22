use super::*;

/// Potential register accesses on a decoded or assembled FP operation. GPR and
/// FPR masks count from bit 0. FPSCR uses the architectural bit positions, e.g.
/// RN is the low two bits. No data-dependent exception outcome is assumed.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Effects {
    /// Bitmask of potentially read GPRs (`r0..r31`).
    pub gpr_read: u32,
    /// Bitmask of potentially written GPRs (`r0..r31`).
    pub gpr_written: u32,
    /// Bitmask of potentially read FPRs (`f0..f31`).
    pub fpr_read: u32,
    /// Bitmask of potentially written FPRs (`f0..f31`).
    pub fpr_written: u32,
    /// Bitmask of potentially read `FPSCR` bits.
    pub fpscr_read: u64,
    /// Bitmask of potentially written `FPSCR` bits.
    pub fpscr_written: u64,
    /// Bitmask of `FPSCR` bits left undefined.
    pub fpscr_undefined: u64,
}

pub(crate) const DRN: u64 = 7 << 32;
pub(crate) const FX: u64 = 1 << 31;
pub(crate) const FEX: u64 = 1 << 30;
pub(crate) const VX: u64 = 1 << 29;
pub(crate) const OX: u64 = 1 << 28;
pub(crate) const UX: u64 = 1 << 27;
pub(crate) const ZX: u64 = 1 << 26;
pub(crate) const XX: u64 = 1 << 25;
pub(crate) const SNAN: u64 = 1 << 24;
pub(crate) const ISI: u64 = 1 << 23;
pub(crate) const IDI: u64 = 1 << 22;
pub(crate) const ZDZ: u64 = 1 << 21;
pub(crate) const IMZ: u64 = 1 << 20;
pub(crate) const VC: u64 = 1 << 19;
pub(crate) const FR_FI: u64 = 3 << 17;
pub(crate) const FPRF: u64 = 31 << 12;
pub(crate) const FPCC: u64 = 15 << 12;
pub(crate) const SOFT: u64 = 1 << 10;
pub(crate) const SQRT: u64 = 1 << 9;
pub(crate) const CVI: u64 = 1 << 8;
pub(crate) const ENABLES: u64 = 0xf8;
pub(crate) const NI: u64 = 4;
pub(crate) const RN: u64 = 3;
pub(crate) const CONTROL: u64 = ENABLES | NI | RN;
pub(crate) const INVALID: u64 = SNAN | ISI | IDI | ZDZ | IMZ | VC | SOFT | SQRT | CVI;
pub(crate) const EXCEPTIONS: u64 = OX | UX | ZX | XX | INVALID;
pub(crate) const SUMMARY: u64 = FX | FEX | VX | OX;
pub(crate) const DEFINED: u64 = DRN | SUMMARY | EXCEPTIONS | FR_FI | FPRF | CONTROL;
pub(crate) const WRITABLE: u64 = DEFINED & !(FEX | VX);

/// FPSCR, Power ISA 3.1C Book I §§4.2.2, 4.6.6–10. Include derived
/// summaries on a possible write and sticky flags on a read-modify-write.
pub(super) fn status(op: Op, i: &Instruction<'_>) -> Effects {
    let imm = |n: usize| match i.operands[n] {
        Imm(v) => v,
        _ => 0,
    };
    let mut e = Effects::default();
    let arithmetic = FR_FI | FPRF | XX;
    let ieee = arithmetic | OX | UX | SNAN;
    let mut writes = match op {
        FADD | FADDS | FSUB | FSUBS => ieee | ISI,
        FMUL | FMULS => ieee | IMZ,
        FDIV | FDIVS => ieee | ZX | IDI | ZDZ,
        FSQRT | FSQRTS => ieee | SQRT,
        FRE | FRES | FRSQRTE | FRSQRTES => {
            e.fpscr_undefined = FR_FI | XX;
            ieee | ZX
                | if matches!(op, FRSQRTE | FRSQRTES) {
                    SQRT
                } else {
                    0
                }
        }
        FMADD | FMADDS | FMSUB | FMSUBS | FNMADD | FNMADDS | FNMSUB | FNMSUBS => ieee | ISI | IMZ,
        FRSP => ieee,
        FCTID | FCTIDZ | FCTIDU | FCTIDUZ | FCTIW | FCTIWZ | FCTIWU | FCTIWUZ => {
            e.fpscr_undefined = FPRF;
            arithmetic | SNAN | CVI
        }
        FCFID | FCFIDU | FCFIDS | FCFIDUS => arithmetic,
        FRIN | FRIZ | FRIP | FRIM => FR_FI | FPRF | SNAN,
        FCMPU => FPCC | SNAN,
        FCMPO => FPCC | SNAN | VC,
        MFFS | MFFSCE => {
            e.fpscr_read = DEFINED;
            if op == MFFSCE { ENABLES } else { 0 }
        }
        MFFSL => {
            e.fpscr_read = DRN | CONTROL | FR_FI | FPRF;
            0
        }
        MFFSCDRN | MFFSCDRNI | MFFSCRN | MFFSCRNI => {
            e.fpscr_read = DRN | CONTROL;
            if matches!(op, MFFSCDRN | MFFSCDRNI) {
                DRN
            } else {
                RN
            }
        }
        MCRFS => {
            let field = 0xf000_0000 >> (4 * (imm(1) & 7));
            e.fpscr_read = field & DEFINED;
            field & (FX | EXCEPTIONS)
        }
        MTFSB0 | MTFSB1 => (FX >> (imm(0) & 31)) & WRITABLE,
        MTFSFI => {
            let n = 7 - (imm(0) & 7) + 8 * (imm(2) & 1);
            (15 << (4 * n)) & WRITABLE
        }
        MTFSF if imm(2) != 0 => WRITABLE,
        MTFSF => {
            let mut fields = 0;
            for k in 0..8 {
                if imm(0) & (1 << k) != 0 {
                    fields |= 15 << (4 * k);
                }
            }
            (fields << (32 * (imm(3) & 1))) & WRITABLE
        }
        _ => 0,
    };
    // Read the controls and old sticky state that may affect the result.
    if writes & EXCEPTIONS != 0 && !matches!(op, MCRFS | MTFSFI | MTFSF | MTFSB0) {
        e.fpscr_read |= FX | (writes & EXCEPTIONS);
        writes |= FX;
        if !matches!(op, MTFSB1 | FCMPU | FCMPO) {
            e.fpscr_read |= NI;
            if !matches!(
                op,
                FCTIDZ | FCTIDUZ | FCTIWZ | FCTIWUZ | FRIN | FRIZ | FRIM | FRIP
            ) {
                e.fpscr_read |= RN;
            }
        }
    }
    if writes & INVALID != 0 {
        writes |= VX;
        e.fpscr_read |= INVALID & !writes;
    }
    if writes & (EXCEPTIONS | ENABLES) != 0 {
        writes |= FEX;
        e.fpscr_read |= (VX | OX | UX | ZX | XX | ENABLES) & !writes;
    }
    if i.modifiers & RECORD != 0 {
        e.fpscr_read |= SUMMARY;
    }
    e.fpscr_written = writes;
    e
}

/// Inspect the explicit and implicit FP register accesses, including both
/// registers of a phased-out pair. Returns None outside scalar FP.
pub fn effects(i: &Instruction<'_>) -> Option<Effects> {
    if i.profile.target != Target::Power || i.profile.options & VLE != 0 {
        return None;
    }
    let op = Op(i.code & !1);
    if matches!(i.code >> 26, 59 | 63)
        && let Some(m) = extended::info(i)
        && m.family == extended::Family::Decimal
    {
        return Some(Effects {
            fpr_read: m.fpr_read,
            fpr_written: m.fpr_written,
            fpscr_read: m.fpscr_read,
            fpscr_written: m.fpscr_written,
            fpscr_undefined: m.fpscr_undefined,
            ..Effects::default()
        });
    }
    let mut e = match i.code >> 26 {
        59 | 63 => {
            describe(op, i.code & 1 != 0).ok()?;
            status(op, i)
        }
        1 if matches!(op, PLFS | PLFD | PSTFS | PSTFD) => Effects::default(),
        31 if indexed(i.code) => Effects::default(),
        48..=55 => Effects::default(),
        57 | 61 if i.code & 3 == 0 => Effects::default(),
        _ => return None,
    };
    for (n, &arg) in i.operands().iter().enumerate() {
        match arg {
            Reg(r) if (FPR..FPR + 32).contains(&r) => {
                let pair = matches!(op, LFDP | LFDPX | STFDP | STFDPX);
                let mask = (if pair { 3 } else { 1 }) << (r - FPR);
                if i.effects.reads & (1 << n) != 0 {
                    e.fpr_read |= mask;
                }
                if i.effects.writes & (1 << n) != 0 {
                    e.fpr_written |= mask;
                }
            }
            Mem(m) => {
                if (1..32).contains(&m.base) {
                    e.gpr_read |= 1 << m.base;
                    if i.modifiers & WRITEBACK != 0 {
                        e.gpr_written |= 1 << m.base;
                    }
                }
                if m.scale == 1 && m.index < 32 {
                    e.gpr_read |= 1 << m.index;
                }
            }
            _ => {}
        }
    }
    Some(e)
}
