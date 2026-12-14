//! POOL32B, non-reservation EVA and cache operations. The amount of
//! memory addressed by a list is the number of transfers times the width.
use super::*;
use standard::Bank;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Form {
    List,
    Pair,
    Hint,
    Cop2,
    Scalar,
    Merge,
}
use Form::*;

struct Transfer {
    name: &'static str,
    form: Form,
    width: u16,
    load: bool,
    code: u32,
    bits: u32,
    feature: u64,
}

impl Transfer {
    fn select(p: Profile, w: u32) -> Option<Self> {
        let r6 = p.options & R6 != 0;
        let wide = p.mode == 64;
        let rt = w >> 21 & 31;
        let (code, bits, feature, name, form, width, load) = match w >> 26 {
            8 => {
                let sub = w >> 12 & 15;
                let load = sub < 8;
                let (name, form, width) = match sub {
                    0 => ("lwc2", Cop2, 32),
                    8 => ("swc2", Cop2, 32),
                    2 => ("ldc2", Cop2, 64),
                    10 => ("sdc2", Cop2, 64),
                    1 => ("lwp", Pair, 32),
                    9 => ("swp", Pair, 32),
                    4 if wide => ("ldp", Pair, 64),
                    12 if wide => ("sdp", Pair, 64),
                    5 => ("lwm32", List, 32),
                    13 => ("swm32", List, 32),
                    7 if wide => ("ldm", List, 64),
                    15 if wide => ("sdm", List, 64),
                    6 => ("cache", Hint, 0),
                    _ => return None,
                };
                // MD00594 6.05 revision history specifies these R6 changes.
                let bits = match form {
                    Cop2 if r6 => 11,
                    Hint if r6 => 9,
                    _ => 12,
                };
                (
                    w & 0xfc00f000,
                    bits,
                    if form == Cop2 { COP2 } else { 0 },
                    name,
                    form,
                    width,
                    load,
                )
            }
            16 if rt == if r6 { 12 } else { 16 } => {
                (w & 0xffe00000, 16, 0, "synci", Hint, 0, false)
            }
            24 if w & 0xf000 == 0x2000 => (
                0x60002000,
                if r6 { 9 } else { 12 },
                0,
                "pref",
                Hint,
                0,
                false,
            ),
            24 => {
                let (name, form, width) = match w & 0xfe00 {
                    0x6000 => ("lbue", Scalar, 8),
                    0x6200 => ("lhue", Scalar, 16),
                    0x6400 if !r6 => ("lwle", Merge, 32),
                    0x6600 if !r6 => ("lwre", Merge, 32),
                    0x6800 => ("lbe", Scalar, 8),
                    0x6a00 => ("lhe", Scalar, 16),
                    0x6e00 => ("lwe", Scalar, 32),
                    0xa000 if !r6 => ("swle", Merge, 32),
                    0xa200 if !r6 => ("swre", Merge, 32),
                    0xa400 => ("prefe", Hint, 0),
                    0xa600 => ("cachee", Hint, 0),
                    0xa800 => ("sbe", Scalar, 8),
                    0xaa00 => ("she", Scalar, 16),
                    0xae00 => ("swe", Scalar, 32),
                    _ => return None,
                };
                (w & 0xfc00fe00, 9, EVA, name, form, width, w & 0x8000 == 0)
            }
            _ => return None,
        };
        Some(Self {
            code,
            bits,
            feature,
            name,
            form,
            width,
            load,
        })
    }
}

fn list(field: u32) -> Option<u32> {
    let count = field & 15;
    if field == 0 || count > 9 {
        return None;
    }
    let saved = ((1 << count.min(8)) - 1) << 16;
    Some(saved | if count == 9 { 1 << 30 } else { 0 } | if field & 16 != 0 { 1 << 31 } else { 0 })
}

pub(super) fn handles(p: Profile, w: u32) -> bool {
    Transfer::select(p, w).is_some()
}

pub(super) fn decode(i: &mut Instruction<'_>, w: u32) -> Result<()> {
    let tr = Transfer::select(i.profile, w).ok_or(Error::Unsupported)?;
    if w >> 26 == 8 || tr.code == 0x60002000 {
        let reserved = 0xfff & !((1 << tr.bits) - 1);
        if w & reserved != 0 {
            return Err(Error::Invalid);
        }
    }
    let rt = w >> 21 & 31;
    let base = w >> 16 & 31;
    let offset = sign(w, tr.bits);
    i.available = tr.feature == 0 || i.profile.options & tr.feature != 0;
    let (operand, width) = match tr.form {
        List => {
            let regs = list(rt).ok_or(Error::Invalid)?;
            if tr.load && regs & (1 << base) != 0 {
                i.modifiers |= UNPREDICTABLE;
            }
            (Imm(regs.into()), tr.width * regs.count_ones() as u16)
        }
        Pair => {
            if rt == 31 || tr.load && rt == base {
                i.modifiers |= UNPREDICTABLE;
            }
            (g(rt), tr.width * 2)
        }
        Hint if tr.code >> 26 == 16 => {
            set(i, tr.code, tr.name, &[mem(base, offset, 0)], 1, 0);
            return Ok(());
        }
        Hint => (Imm(rt.into()), 0),
        Cop2 => (Bank::Cop2.field(rt), tr.width),
        Scalar => (g(rt), tr.width),
        Merge => {
            i.modifiers |= PARTIAL;
            (g(rt), tr.width)
        }
    };
    let (reads, writes) = match tr.form {
        Hint => (2, 0),
        Merge if tr.load => (3, 1),
        _ if tr.load => (2, 1),
        _ => (1, 2),
    };
    set(
        i,
        tr.code,
        tr.name,
        &[operand, mem(base, offset, width)],
        reads,
        writes,
    );
    Ok(())
}

#[cfg(feature = "encode")]
pub(super) fn encode(i: &Instruction<'_>) -> Result<u32> {
    let tr = Transfer::select(i.profile, i.code).ok_or(Error::Unsupported)?;
    let [a, b, ..] = i.operands;
    let (field, source) = match tr.form {
        List => (
            (1..=25)
                .find(|&n| list(n).is_some_and(|mask| a == Imm(mask.into())))
                .ok_or(Error::Operand)?,
            b,
        ),
        Hint if tr.code >> 26 == 16 => (0, a),
        Hint => (u(a, 5)?, b),
        Cop2 => (Bank::Cop2.index(a)?, b),
        _ => (r(a)?, b),
    };
    let Mem(m) = source else {
        return Err(Error::Operand);
    };
    Ok(tr.code | field << 21 | r(Reg(m.base))? << 16 | signed(m.displacement, tr.bits)?)
}

/// A wide register list uses a nonempty prefix of $16 through $23, then
/// optionally $30 after all eight, and independently $31. A lone $31 is
/// also legal. For narrow lists, $31 and one to four saved GPRs are required.
#[cfg(feature = "asm")]
pub fn multiple(
    p: Profile,
    ip: u64,
    code: u32,
    mask: u32,
    base: u8,
    displacement: i16,
) -> Result<Instruction<'static>> {
    let bits = match code {
        0x20005000 | 0x2000d000 | 0x45000000 | 0x45400000 | 0x44020000 | 0x440a0000 => 32,
        0x20007000 | 0x2000f000 => 64,
        _ => return Err(Error::Operand),
    };
    if base >= 32 {
        return Err(Error::Operand);
    }
    from_code(
        p,
        ip,
        code,
        &[
            Imm(mask.into()),
            mem(
                base.into(),
                displacement.into(),
                bits * mask.count_ones() as u16,
            ),
        ],
    )
}
