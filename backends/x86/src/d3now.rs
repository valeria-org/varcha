//! AMD 3DNow! and the Cyrix reciprocal operations.
//! The selector belongs to the opcode, even though it follows the address.
use super::*;
use forms::{Form, Slot::*};

pub(super) const FEMMS: u16 = 0x10e;
pub(super) const ESCAPE: u16 = 0x10f;
const UNKNOWN: u8 = 0x7f;

/// AMD 3DNow! operations, encoded as 0F 0F /r with a trailing selector byte. Each
/// operation takes a destination MM register and an MM register or 64-bit memory source.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum D3NowOp {
    /// PI2FW (0F 0F /r 0C): convert packed 16-bit integers to single precision. Extended 3DNow!.
    Pi2fw,
    /// PI2FD (0F 0F /r 0D): convert packed 32-bit integers to single precision.
    Pi2fd,
    /// PF2IW (0F 0F /r 1C): convert packed single precision to 16-bit integers. Extended
    /// 3DNow!.
    Pf2iw,
    /// PF2ID (0F 0F /r 1D): convert packed single precision to 32-bit integers.
    Pf2id,
    /// PFRCPV (0F 0F /r 86): Cyrix packed reciprocal approximation. Needs [`CYRIX_D3NOW`].
    Pfrcpv,
    /// PFRSQRTV (0F 0F /r 87): Cyrix packed reciprocal square root approximation. Needs
    /// [`CYRIX_D3NOW`].
    Pfrsqrtv,
    /// PFNACC (0F 0F /r 8A): packed negative accumulate. Extended 3DNow!.
    Pfnacc,
    /// PFPNACC (0F 0F /r 8E): packed mixed positive-negative accumulate. Extended 3DNow!.
    Pfpnacc,
    /// PFCMPGE (0F 0F /r 90): packed compare greater than or equal.
    Pfcmpge,
    /// PFMIN (0F 0F /r 94): packed minimum.
    Pfmin,
    /// PFRCP (0F 0F /r 96): scalar reciprocal approximation.
    Pfrcp,
    /// PFRSQRT (0F 0F /r 97): scalar reciprocal square root approximation.
    Pfrsqrt,
    /// PFSUB (0F 0F /r 9A): packed subtract.
    Pfsub,
    /// PFADD (0F 0F /r 9E): packed add.
    Pfadd,
    /// PFCMPGT (0F 0F /r A0): packed compare greater than.
    Pfcmpgt,
    /// PFMAX (0F 0F /r A4): packed maximum.
    Pfmax,
    /// PFRCPIT1 (0F 0F /r A6): first reciprocal refinement step.
    Pfrcpit1,
    /// PFRSQIT1 (0F 0F /r A7): first reciprocal square root refinement step.
    Pfrsqit1,
    /// PFSUBR (0F 0F /r AA): packed reverse subtract.
    Pfsubr,
    /// PFACC (0F 0F /r AE): packed accumulate.
    Pfacc,
    /// PFCMPEQ (0F 0F /r B0): packed compare equal.
    Pfcmpeq,
    /// PFMUL (0F 0F /r B4): packed multiply.
    Pfmul,
    /// PFRCPIT2 (0F 0F /r B6): second reciprocal or reciprocal square root refinement step.
    Pfrcpit2,
    /// PMULHRW (0F 0F /r B7): packed 16-bit multiply, high result rounded.
    Pmulhrw,
    /// PSWAPD (0F 0F /r BB): swap the two 32-bit halves. Extended 3DNow!.
    Pswapd,
    /// PAVGUSB (0F 0F /r BF): packed unsigned byte average.
    Pavgusb,
}
use D3NowOp::*;

impl D3NowOp {
    /// Each operation, its final opcode byte and its assembly spelling.
    pub const ALL: [(Self, u8, &'static str); 26] = [
        (Pi2fw, 0x0c, "pi2fw"),
        (Pi2fd, 0x0d, "pi2fd"),
        (Pf2iw, 0x1c, "pf2iw"),
        (Pf2id, 0x1d, "pf2id"),
        (Pfrcpv, 0x86, "pfrcpv"),
        (Pfrsqrtv, 0x87, "pfrsqrtv"),
        (Pfnacc, 0x8a, "pfnacc"),
        (Pfpnacc, 0x8e, "pfpnacc"),
        (Pfcmpge, 0x90, "pfcmpge"),
        (Pfmin, 0x94, "pfmin"),
        (Pfrcp, 0x96, "pfrcp"),
        (Pfrsqrt, 0x97, "pfrsqrt"),
        (Pfsub, 0x9a, "pfsub"),
        (Pfadd, 0x9e, "pfadd"),
        (Pfcmpgt, 0xa0, "pfcmpgt"),
        (Pfmax, 0xa4, "pfmax"),
        (Pfrcpit1, 0xa6, "pfrcpit1"),
        (Pfrsqit1, 0xa7, "pfrsqit1"),
        (Pfsubr, 0xaa, "pfsubr"),
        (Pfacc, 0xae, "pfacc"),
        (Pfcmpeq, 0xb0, "pfcmpeq"),
        (Pfmul, 0xb4, "pfmul"),
        (Pfrcpit2, 0xb6, "pfrcpit2"),
        (Pmulhrw, 0xb7, "pmulhrw"),
        (Pswapd, 0xbb, "pswapd"),
        (Pavgusb, 0xbf, "pavgusb"),
    ];
    /// Required bit in `Profile::extensions`: [`D3NOW`], [`D3NOWEXT`] or [`CYRIX_D3NOW`].
    pub fn extensions(self) -> u64 {
        match self {
            Pi2fw | Pf2iw | Pfnacc | Pfpnacc | Pswapd => D3NOWEXT,
            Pfrcpv | Pfrsqrtv => CYRIX_D3NOW,
            _ => D3NOW,
        }
    }
    /// Destination MM register followed by an MM register or 64-bit memory.
    #[cfg(feature = "encode")]
    pub fn build(self, p: Profile, args: &[Operand<'_>]) -> Result<Instruction<'static>> {
        let id = self as u8;
        construct::make_with_subop(p, ESCAPE, id & 15, 8, 0, args, id >> 4)
    }
}

/// Identify an assigned trailing opcode. FEMMS has no selector.
pub fn d3now_op(i: &Instruction<'_>) -> Option<D3NowOp> {
    if i.profile.target != Target::X86 || forms::key(i.code) != ESCAPE {
        return None;
    }
    let id = ((i.code >> 10) & 15) | ((i.code >> 23) & 0x70);
    D3NowOp::ALL.get(id as usize).map(|t| t.0)
}

pub(super) fn effects(i: &Instruction<'_>) -> Effects {
    let Some(op) = d3now_op(i) else {
        return Effects::default();
    };
    Effects {
        writes: 1,
        reads: match op {
            Pi2fw | Pi2fd | Pf2iw | Pf2id | Pfrcpv | Pfrsqrtv | Pfrcp | Pfrsqrt | Pswapd => 2,
            _ => 3,
        },
        ..Effects::default()
    }
}

pub(super) fn form(op: u16, g: u8, size: u8, subop: u8) -> Result<Form> {
    if size != 8 || g >= 16 || subop >= 8 {
        return Err(Error::Operand);
    }
    let (name, slots) = match op {
        FEMMS if g == forms::NONE && subop == 0 => ("femms", [Empty; 3]),
        ESCAPE => {
            let id = g | (subop << 4);
            let name = if id == UNKNOWN {
                "3dnow"
            } else {
                D3NowOp::ALL.get(id as usize).ok_or(Error::Operand)?.2
            };
            (name, [Mmx, RmMmx, Empty])
        }
        _ => return Err(Error::Operand),
    };
    Ok(Form {
        op,
        g,
        size,
        subop,
        name,
        slots,
    })
}

pub(super) fn finish(i: &mut Instruction<'_>, selector: u8) -> Result<Form> {
    let id = D3NowOp::ALL
        .iter()
        .find(|t| t.1 == selector)
        .map_or(UNKNOWN, |t| t.0 as u8);
    let f = form(ESCAPE, id & 15, 8, id >> 4)?;
    if id == UNKNOWN {
        // Expose an unassigned selector as raw data, never as an
        // editable immediate of an assigned operation.
        i.operands[2] = Operand::Imm(selector.into());
    }
    i.code = f.id(i.modifiers);
    i.mnemonic = f.name;
    if i.profile.options & STRICT_ENCODING != 0 && (id == UNKNOWN || invalid_mode(i)) {
        return Err(Error::Invalid);
    }
    Ok(f)
}

pub(super) fn invalid_mode(i: &Instruction<'_>) -> bool {
    i.profile.mode == 64 && matches!(d3now_op(i), Some(Pfrcpv | Pfrsqrtv))
}

pub(super) fn available(i: &Instruction<'_>) -> bool {
    let required = if forms::key(i.code) == FEMMS {
        D3NOW
    } else if let Some(op) = d3now_op(i) {
        if invalid_mode(i) {
            return false;
        }
        op.extensions()
    } else {
        return false;
    };
    i.profile.extensions & required != 0
}

#[cfg(feature = "encode")]
pub(super) fn selector(f: Form) -> Result<u8> {
    D3NowOp::ALL
        .get((f.g | (f.subop << 4)) as usize)
        .map(|t| t.1)
        .ok_or(Error::Operand)
}
