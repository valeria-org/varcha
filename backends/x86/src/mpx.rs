//! Intel MPX reassigns selected 0F 1A/1B NOPs only when explicitly enabled.
//! See MPX.md for the profile, address rules and comparison evidence.
use super::*;
use forms::{Form, Slot};

/// Select Intel MPX interpretation in `Profile::extensions_1`.
pub const MPX: u64 = 1 << 27;

impl Register {
    /// Bounds register field. Only BND0–3 are architectural. The other
    /// encodings are preserved for diagnostics on structural decodes.
    pub const fn bnd(index: u8) -> Result<Self> {
        if index < 16 {
            Ok(Self(341 + index as u16))
        } else {
            Err(Error::Operand)
        }
    }

    /// Whether this is a bounds register BND0–BND15, including the non-architectural
    /// BND4–BND15.
    pub const fn is_bnd(self) -> bool {
        matches!(self.0, 341..=356)
    }
}

/// MPX instruction family. BNDMOV has separate load and store form IDs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MpxOp {
    /// BNDLDX (0F 1A, no prefix): load bounds from the bound table entry for a pointer.
    Bndldx,
    /// BNDSTX (0F 1B, no prefix): store bounds to the bound table entry for a pointer.
    Bndstx,
    /// BNDMOV (66 0F 1A/1B): move bounds between bounds registers and memory.
    Bndmov,
    /// BNDCL (F3 0F 1A): check an address against the lower bound.
    Bndcl,
    /// BNDCU (F2 0F 1A): check an address against the upper bound in ones' complement.
    Bndcu,
    /// BNDCN (F2 0F 1B): check an address against the upper bound, not complemented.
    Bndcn,
    /// BNDMK (F3 0F 1B): make bounds from a memory address expression.
    Bndmk,
}
use MpxOp::*;

impl MpxOp {
    /// Every operation, in declaration order.
    pub const ALL: [Self; 7] = [Bndldx, Bndstx, Bndmov, Bndcl, Bndcu, Bndcn, Bndmk];
    /// Canonical mnemonic.
    pub const fn mnemonic(self) -> &'static str {
        match self {
            Bndldx => "bndldx",
            Bndstx => "bndstx",
            Bndmov => "bndmov",
            Bndcl => "bndcl",
            Bndcu => "bndcu",
            Bndcn => "bndcn",
            Bndmk => "bndmk",
        }
    }

    /// BNDLDX and BNDSTX take a base plus displacement and a separate,
    /// unscaled pointer register in the index field. Use memory width zero.
    pub const fn uses_mib(self) -> bool {
        matches!(self, Bndldx | Bndstx)
    }

    const fn memory_only(self) -> bool {
        self.uses_mib() || matches!(self, Bndmk)
    }

    /// Build a checked MPX instruction. Register-to-register BNDMOV selects
    /// opcode 1A. Use `from_code` to preserve an existing 1B form.
    #[cfg(feature = "encode")]
    pub fn build(self, p: Profile, args: &[Operand<'_>]) -> Result<Instruction<'static>> {
        let [dst, _] = args else {
            return Err(Error::Operand);
        };
        let (op, g) = match self {
            Bndldx => (0x11a, 0),
            Bndstx => (0x11b, 0),
            Bndmov if matches!(dst, Operand::Mem(_)) => (0x11b, 1),
            Bndmov => (0x11a, 1),
            Bndcl => (0x11a, 2),
            Bndcu => (0x11a, 3),
            Bndcn => (0x11b, 3),
            Bndmk => (0x11b, 2),
        };
        let mods = if p.mode == 16 && args.iter().any(|a| matches!(a, Operand::Mem(_))) {
            ADDR_OVERRIDE
        } else {
            0
        };
        construct::make(p, op, g, size(p.mode), mods, args)
    }
}

/// Classify a bounds operation, including a recognized but unavailable form.
pub fn mpx_op(i: &Instruction<'_>) -> Option<MpxOp> {
    if i.profile.target != Target::X86 {
        return None;
    }
    kind(forms::key(i.code), ((i.code >> 10) & 15) as u8)
}

// Keep the legacy opcode in the form key. Group 8 already denotes the
// reserved NOP. Groups 0–3 encode none, 66, F3 and F2 respectively.
#[inline]
pub(super) fn kind(op: u16, g: u8) -> Option<MpxOp> {
    Some(match (op, g) {
        (0x11a, 0) => Bndldx,
        (0x11b, 0) => Bndstx,
        (0x11a | 0x11b, 1) => Bndmov,
        (0x11a, 2) => Bndcl,
        (0x11a, 3) => Bndcu,
        (0x11b, 3) => Bndcn,
        (0x11b, 2) => Bndmk,
        _ => return None,
    })
}

#[inline]
pub(super) fn active(p: Profile, op: u16, mods: u64) -> bool {
    matches!(op, 0x11a | 0x11b)
        && p.extensions_1 & (MPX | FORCE_RESERVED_NOP) == MPX
        && mods & REX2 == 0
}

pub(super) fn selector(op: u16, mr: u8, os: bool, rep: u8) -> Option<u8> {
    let g = match rep {
        0xf3 => 2,
        0xf2 => 3,
        _ => u8::from(os),
    };
    // Intel specifies the register variants of LDX, STX and MK as NOPs.
    let k = kind(op, g)?;
    (mr < 0xc0 || !k.memory_only()).then_some(g)
}

pub(super) fn size(mode: u32) -> u8 {
    if mode == 64 { 8 } else { 4 }
}

pub(super) fn form(op: u16, g: u8, size: u8, subop: u8, k: MpxOp) -> Result<Form> {
    if !matches!(size, 4 | 8) || subop != 0 {
        return Err(Error::Operand);
    }
    let rm = Slot::Rm(match k {
        Bndmov => 2 * size,
        Bndldx | Bndstx => 0,
        _ => size,
    });
    let slots = if op == 0x11b && g <= 1 {
        [rm, Slot::Bnd, Slot::Empty]
    } else {
        [Slot::Bnd, rm, Slot::Empty]
    };
    Ok(Form {
        op,
        g,
        size,
        subop,
        slots,
        name: k.mnemonic(),
    })
}

pub(super) fn validate(f: Form, p: Profile, mods: u64) -> Result<()> {
    if p.extensions_1 & (MPX | FORCE_RESERVED_NOP) != MPX {
        return Err(Error::Profile);
    }
    if f.size != size(p.mode)
        || mods & !(ADDR_OVERRIDE | SEGMENT_MASK) != 0
        || p.mode == 64 && mods & ADDR_OVERRIDE != 0
    {
        return Err(Error::Invalid);
    }
    Ok(())
}

pub(super) fn check_memory(k: MpxOp, ops: &[Operand<'_>], mods: u64) -> Result<()> {
    let Some(m) = ops.iter().find_map(|op| match op {
        Operand::Mem(m) => Some(m),
        _ => None,
    }) else {
        return if k.memory_only() || mods & ADDR_OVERRIDE != 0 {
            Err(Error::Operand)
        } else {
            Ok(())
        };
    };
    // Reject edits that would imply multiplication of the pointer.
    if k.uses_mib() && m.scale > 1 {
        return Err(Error::Operand);
    }
    Ok(())
}

pub(super) fn invalid_operand(k: MpxOp, i: &Instruction<'_>) -> bool {
    i.operands().iter().any(|arg| match arg {
        Operand::Reg(id) => matches!(*id, 345..=356),
        Operand::Mem(m) => {
            address_bits(i.profile, i.modifiers) == 16 || m.target.is_some() && k.memory_only()
        }
        _ => false,
    })
}

#[cfg(feature = "encode")]
pub(super) fn bound_field(a: Operand<'_>) -> Result<u8> {
    match a {
        Operand::Reg(id @ 341..=344) => Ok((id - 341) as u8),
        _ => Err(Error::Operand),
    }
}

pub(super) fn effects(k: MpxOp, i: &Instruction<'_>) -> Effects {
    // Address-only arguments contribute no explicit data read/write. The
    // translated bounds table is implicit, not the memory operand itself.
    let (reads, writes) = match k {
        Bndmov => (2, 1),
        Bndldx | Bndmk => (0, 1),
        Bndstx => (2, 0),
        Bndcl | Bndcu | Bndcn => (
            if matches!(i.operands[1], Operand::Reg(_)) {
                3
            } else {
                1
            },
            0,
        ),
    };
    Effects {
        reads,
        writes,
        ..Effects::default()
    }
}
