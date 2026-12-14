//! Static register accesses for the dedicated encodings and assigned HINTs.
use super::*;

const X15: u32 = 1 << 15;
const X16: u32 = 1 << 16;
const X17: u32 = 1 << 17;
const LR: u32 = 1 << 30;
const STACK: u32 = 1 << 31;

/// Physical X-register masks use bit 31 for SP and omit XZR. The PACM
/// alternatives are additional reads only if PSTATE.PACM selects them.
/// Accesses describe nominal operation, without evaluating runtime traps.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Info {
    /// Minimum extension. PAUTH_LR also enables PAUTH.
    pub options: u64,
    /// X registers read, in the mask layout described above.
    pub gpr_read: u32,
    /// X registers written, in the mask layout described above.
    pub gpr_written: u32,
    /// Additional X registers read when PSTATE.PACM selects the PACM alternative.
    pub gpr_read_if_pacm: u32,
    /// Bytes read from memory by LDRAA and LDRAB, otherwise zero.
    pub read_bytes: u8,
    /// PC contributes to the modifier, including an explicit label displacement.
    pub pc_read: bool,
    /// Whether the PC contributes to the modifier when PSTATE.PACM selects the PACM
    /// alternative.
    pub pc_read_if_pacm: bool,
    /// The PACM hint can set or clear PSTATE.PACM depending on runtime state.
    pub pacm_written: bool,
    /// Also reads ELR and SPSR at the selected exception level.
    pub exception_return: bool,
    /// An assigned HINT on a profile without the extension acts as NOP.
    pub inactive_hint: bool,
}

fn bit(n: u16) -> u32 {
    match n {
        32..=62 => 1 << (n - 32),
        SP => STACK,
        _ => 0,
    }
}

/// Includes the effects of implicitly named X15, X16, X17, X30 and SP.
/// For disabled dedicated forms, see [Instruction::available] as well.
pub fn info(i: &Instruction<'_>) -> Option<Info> {
    if let Some(hint) = system::Hint::of(i) {
        return hint_info(i.profile, hint.immediate());
    }
    let f = Form::of(i)?;
    let lr = i.profile.options & PAUTH_LR != 0;
    let mut e = Info {
        options: f.options(),
        ..Info::default()
    };
    if f.is_load() {
        let m = load::effects(i)?;
        e.gpr_read = m.gpr_read;
        e.gpr_written = m.gpr_written;
        e.read_bytes = m.read_bytes;
        return Some(e);
    }
    for (n, &arg) in i.operands().iter().enumerate() {
        if let Reg(id) = arg {
            if i.effects.reads & (1 << n) != 0 {
                e.gpr_read |= bit(id);
            }
            if i.effects.writes & (1 << n) != 0 {
                e.gpr_written |= bit(id);
            }
        }
    }
    match f.shape {
        SignPc | AuthReg | AuthLabel => {
            e.gpr_read |= LR | STACK;
            e.gpr_written = LR;
            e.pc_read = f.shape != AuthReg;
        }
        Triple => {
            e.gpr_read = X17 | X16 | X15;
            e.gpr_written = X17;
        }
        Branch | BranchZero if i.modifiers & LINK != 0 => e.gpr_written = LR,
        Return | ReturnReg | ReturnLabel => {
            e.gpr_read |= LR | STACK;
            e.pc_read = f.shape == ReturnLabel;
            if f.shape == Return && lr {
                e.gpr_read_if_pacm = X16;
            }
        }
        Exception => {
            e.gpr_read = STACK;
            e.exception_return = true;
        }
        _ => {}
    }
    Some(e)
}

fn hint_info(p: Profile, sel: u8) -> Option<Info> {
    let feature = match sel {
        7 | 8 | 10 | 12 | 14 | 24..=31 => PAUTH,
        39 => PAUTH_LR,
        _ => return None,
    };
    let inactive_hint = !enabled(p, feature);
    let mut e = Info {
        options: feature,
        inactive_hint,
        ..Info::default()
    };
    if inactive_hint {
        return Some(e);
    }
    let lr = p.options & PAUTH_LR != 0;
    match sel {
        39 => e.pacm_written = true,
        8 | 10 | 12 | 14 => {
            e.gpr_read = X17 | X16;
            e.gpr_written = X17;
            if lr {
                e.gpr_read_if_pacm = X15;
            }
        }
        _ => {
            e.gpr_read = LR;
            e.gpr_written = LR;
            if matches!(sel, 25 | 27 | 29 | 31) {
                e.gpr_read |= STACK;
                if lr {
                    if sel < 28 {
                        e.pc_read_if_pacm = true;
                    } else {
                        e.gpr_read_if_pacm = X16;
                    }
                }
            }
        }
    }
    Some(e)
}
