use super::*;

/// Potential accesses. Bit n represents register n, with v0..v31 in bits
/// 32..63 of the VSR masks. A pair touches both bits. VSCR and FPSCR use
/// their architectural bit positions. See the parent module for CR fields.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Effects {
    /// Bitmask of potentially read GPRs (`r0..r31`).
    pub gpr_read: u32,
    /// Bitmask of potentially written GPRs (`r0..r31`).
    pub gpr_written: u32,
    /// Bitmask of potentially read VSRs (`vs0..vs63`).
    pub vsr_read: u64,
    /// Bitmask of potentially written VSRs (`vs0..vs63`).
    pub vsr_written: u64,
    /// Bitmask of potentially read `VSCR` bits.
    pub vscr_read: u32,
    /// Bitmask of potentially written `VSCR` bits.
    pub vscr_written: u32,
    /// Bitmask of potentially read `FPSCR` bits.
    pub fpscr_read: u64,
    /// Bitmask of potentially written `FPSCR` bits.
    pub fpscr_written: u64,
    /// Bitmask of `FPSCR` bits left undefined.
    pub fpscr_undefined: u64,
}
const VSCR_SAT: u32 = 1;
const VSCR_NJ: u32 = 1 << 16;

pub(super) fn modifiers(i: &mut Instruction<'_>, d: Recipe) {
    if d.fields.first() == Some(&At) {
        if d.flags & SAT != 0 {
            i.modifiers |= READ_VSCR | WRITE_VSCR;
        }
        if d.flags & FLOAT != 0 {
            i.modifiers |= READ_FPSCR | WRITE_FPSCR;
        }
    } else if d.code >> 26 == 4 {
        if d.flags & (SAT | FLOAT) != 0 || d.flags == STATUS {
            i.modifiers |= READ_VSCR
        }
        if d.flags & SAT != 0 || d.flags == STATUS | STORE {
            i.modifiers |= WRITE_VSCR
        }
    } else if d.flags & FLOAT != 0 {
        if !matches!(d.code & 2047, 0x1d8 | 0x4a8 | 0x5a8) {
            i.modifiers |= READ_FPSCR
        }
        i.modifiers |= WRITE_FPSCR;
    }
}

// Book I, VSX. Vector arithmetic updates the sticky exception state but
// does not write the scalar result classification or rounding flags.
fn vsx_status(d: Recipe, e: &mut Effects) {
    use crate::fp::effects::*;
    let k = d.code & 2047;
    let scalar = if k & 512 == 0 { FPRF | FR_FI } else { 0 };
    let ieee = OX | UX | XX | SNAN;
    let write = match k {
        0x1d8 | 0x4a8 | 0x5a8 => FPCC,
        0x118 => FPCC | SNAN,
        0x158 => FPCC | SNAN | VC,
        0x018 | 0x218 | 0x318 | 0x618 | 0x718 => SNAN,
        0x058 | 0x098 | 0x258 | 0x298 | 0x358 | 0x398 | 0x658 | 0x698 | 0x758 | 0x798 => SNAN | VC,
        0x028 | 0x068 | 0x128 | 0x168 => {
            e.fpscr_undefined = FR_FI | XX;
            scalar
                | SNAN
                | ZX
                | XX
                | if k == 0x128 { 0 } else { OX | UX }
                | if k & 64 == 0 { SQRT } else { 0 }
        }
        0x228 | 0x328 => SNAN | ZX | SQRT,
        0x268 | 0x368 => SNAN | ZX | OX | UX,
        0x02c => scalar | ieee | SQRT,
        0x12c | 0x22c | 0x32c => scalar | SNAN | XX | SQRT,
        0x120 | 0x160 | 0x220 | 0x260 | 0x320 | 0x360 | 0x520 | 0x560 | 0x620 | 0x660 | 0x720
        | 0x760 => {
            e.fpscr_undefined = scalar & FPRF;
            scalar | XX | SNAN | CVI
        }
        0x124 | 0x164 | 0x1a4 | 0x1e4 | 0x224 | 0x264 | 0x2a4 | 0x2e4 | 0x324 | 0x364 | 0x3a4
        | 0x3e4 => scalar | SNAN,
        0x1ac | 0x2ac | 0x3ac => scalar | SNAN | XX,
        0x2a0 | 0x2e0 | 0x4a0 | 0x4e0 | 0x5a0 | 0x5e0 | 0x6a0 | 0x6e0 | 0x7a0 | 0x7e0 => {
            scalar | XX
        }
        0x400 | 0x440 | 0x480 | 0x4c0 | 0x500 | 0x540 | 0x600 | 0x640 | 0x700 | 0x740 => SNAN,
        0x424 | 0x464 | 0x624 => scalar | ieee,
        0x524 | 0x724 => scalar | SNAN,
        0x56c | 0x76c => scalar | if d.code & 1 << 16 != 0 { ieee } else { SNAN },
        _ if k & 8 != 0 => scalar | ieee | ISI | IMZ,
        _ => {
            scalar
                | ieee
                | match k & 0xc0 {
                    0 | 64 => ISI,
                    128 => IMZ,
                    _ => ZX | IDI | ZDZ,
                }
        }
    };
    fp_sticky(e, write, matches!(k, 0x228 | 0x268 | 0x328 | 0x368));
}

fn fp_sticky(e: &mut Effects, mut write: u64, estimate: bool) {
    use crate::fp::effects::*;
    if write & EXCEPTIONS != 0 {
        e.fpscr_read |= FX | ENABLES | (write & EXCEPTIONS);
        if (write & XX != 0 && write & CVI == 0) || estimate {
            e.fpscr_read |= RN
        }
        if write & (OX | UX | XX | SQRT | CVI) != 0 {
            e.fpscr_read |= NI
        }
        write |= FX | FEX;
        if write & INVALID != 0 {
            e.fpscr_read |= INVALID;
            write |= VX;
        }
        e.fpscr_read |= (VX | OX | UX | ZX | XX) & !write;
    }
    e.fpscr_written = write;
}

/// Inspect the explicit and implicit state of a decoded or assembled operation.
/// Memory addresses read their base (except the zero sentinel) and index GPRs.
/// The dedicated count operand on length-limited transfers is a GPR read.
pub fn effects(i: &Instruction<'_>) -> Option<Effects> {
    if i.code >> 26 == 63
        && let Some(m) = extended::info(i)
        && (m.vsr_read | m.vsr_written) >> 32 != 0
    {
        return Some(Effects {
            vsr_read: m.vsr_read,
            vsr_written: m.vsr_written,
            fpscr_read: m.fpscr_read,
            fpscr_written: m.fpscr_written,
            fpscr_undefined: m.fpscr_undefined,
            ..Effects::default()
        });
    }
    let d = identified(i)?;
    let mut e = Effects::default();
    if d.fields.first() == Some(&At) {
        use crate::fp::effects::*;
        let m = mma::details(i, d)?;
        e.vsr_read = m.vsr_read;
        e.vsr_written = m.vsr_written;
        if let mma::Operation::Ger(op) = m.operation {
            if op.saturates() {
                e.vscr_read = VSCR_SAT;
                e.vscr_written = VSCR_SAT;
            }
            if op.floating_point() {
                // Book I pp. 890, 895. Rank-two operations sum two products,
                // so even plain XVF16GER2 can encounter infinity minus infinity.
                let add = op.rank() > 1 || op.accumulates();
                let flags = OX | UX | XX | SNAN | IMZ | if add { ISI } else { 0 };
                fp_sticky(&mut e, flags, false);
            }
        }
        return Some(e);
    }
    if d.code >> 26 == 4 {
        if d.flags & SAT != 0 {
            e.vscr_read |= VSCR_SAT;
            e.vscr_written |= VSCR_SAT
        }
        if d.flags & FLOAT != 0 {
            e.vscr_read |= VSCR_NJ
        }
        if d.flags == STATUS {
            e.vscr_read = VSCR_SAT | VSCR_NJ
        }
        if d.flags == STATUS | STORE {
            e.vscr_written = VSCR_SAT | VSCR_NJ
        }
    } else if d.flags & FLOAT != 0 {
        vsx_status(d, &mut e)
    }
    for (n, field) in d.fields.iter().enumerate() {
        let read = i.effects.reads & (1 << n) != 0;
        let write = i.effects.writes & (1 << n) != 0;
        match i.operands[n] {
            Reg(r) if r < 32 => {
                if read {
                    e.gpr_read |= 1 << r
                }
                if write {
                    e.gpr_written |= 1 << r
                }
            }
            Reg(r) => {
                let mask = if *field == Pair { 3 } else { 1 } << vsr_index(r)?;
                if read {
                    e.vsr_read |= mask
                }
                if write {
                    e.vsr_written |= mask
                }
            }
            Mem(m) => {
                if (1..32).contains(&m.base) {
                    e.gpr_read |= 1 << m.base
                }
                if m.scale == 1 && m.index < 32 {
                    e.gpr_read |= 1 << m.index
                }
            }
            _ => {}
        }
    }
    Some(e)
}
