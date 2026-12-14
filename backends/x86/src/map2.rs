//! EVEX 0F38 instructions with indexed vector memory, fixed register
//! groups or feature sets distinct from the ordinary packed forms.
use super::*;
use forms::{Form, Slot};

pub(super) const fn contains(op: u16, g: u8) -> bool {
    g >= 8
        && match op {
            0x752 | 0x753 | 0x79a | 0x79b | 0x7aa | 0x7ab => g & 3 == 3,
            0x768
            | 0x790..=0x793
            | 0x7a0..=0x7a3
            | 0x7c6..=0x7c8
            | 0x7ca..=0x7cd
            | 0x7cf
            | 0x7dc..=0x7df => true,
            _ => false,
        }
}
pub(super) const fn prefetch(op: u16) -> bool {
    matches!(op, 0x7c6 | 0x7c7)
}
const fn gather(op: u16) -> bool {
    matches!(op, 0x790..=0x793)
}
pub(super) const fn vsib(op: u16) -> bool {
    gather(op) || matches!(op, 0x7a0..=0x7a3) || prefetch(op)
}
fn four(op: u16) -> bool {
    matches!(op, 0x752 | 0x753 | 0x79a | 0x79b | 0x7aa | 0x7ab)
}
fn er(op: u16) -> bool {
    matches!(op, 0x7c8 | 0x7ca..=0x7cd)
}
pub(super) fn scalar(op: u16) -> bool {
    matches!(op, 0x79b | 0x7ab | 0x7cb | 0x7cd)
}
pub(super) fn group(op: u16, pp: u8, w: bool) -> u8 {
    8 | pp | (u8::from(w && !matches!(op, 0x7dc..=0x7df)) << 2)
}
pub(super) fn length(op: u16, p2: u8, register: bool, mods: &mut u64) -> Result<u8> {
    let ll = (p2 >> 5) & 3;
    if p2 & 16 != 0 {
        if register {
            if !er(op) {
                return Err(Error::Invalid);
            }
            *mods |= 5 << 21;
            return Ok(if scalar(op) { 16 } else { 64 });
        }
        *mods |= BROADCAST;
    }
    if ll == 3 {
        return Err(Error::Invalid);
    }
    Ok(if scalar(op) { 16 } else { 16 << ll })
}
/// The encoded width describes the wider of the index and data vectors.
/// Dword indices for qword elements therefore use half-size vectors.
pub(super) fn index_size(f: Form) -> u8 {
    if !vsib(f.op) {
        return 0;
    }
    if f.op & 1 == 0 && f.g & 4 != 0 {
        (f.size / 2).max(16)
    } else {
        f.size
    }
}
const PREFETCH: [[&str; 4]; 4] = [
    [
        "vgatherpf0dps",
        "vgatherpf0dpd",
        "vgatherpf0qps",
        "vgatherpf0qpd",
    ],
    [
        "vgatherpf1dps",
        "vgatherpf1dpd",
        "vgatherpf1qps",
        "vgatherpf1qpd",
    ],
    [
        "vscatterpf0dps",
        "vscatterpf0dpd",
        "vscatterpf0qps",
        "vscatterpf0qpd",
    ],
    [
        "vscatterpf1dps",
        "vscatterpf1dpd",
        "vscatterpf1qps",
        "vscatterpf1qpd",
    ],
];
pub(super) fn form(op: u16, g: u8, size: u8, subop: u8) -> Result<Form> {
    use Slot::*;
    if !matches!(size, 16 | 32 | 64) || !prefetch(op) && subop != 0 {
        return Err(Error::Operand);
    }
    if scalar(op) {
        if size != 16 {
            return Err(Error::Invalid);
        }
    } else if (er(op) || four(op) || prefetch(op)) && size != 64 {
        return Err(Error::Invalid);
    }
    let w = usize::from(g & 4 != 0);
    let data = if op & 1 != 0 && w == 0 {
        (size / 2).max(16)
    } else {
        size
    };
    let full = [Reg(size), VSource, Rm(size)];
    let unary = [Reg(size), Rm(size), Empty];
    let load = [Reg(data), Rm(data), Empty];
    let store = [Rm(data), Reg(data), Empty];
    let (name, slots) = match (op, g) {
        (0x752, 11) => ("vp4dpwssd", full),
        (0x753, 11) => ("vp4dpwssds", full),
        (0x768, 11 | 15) => (
            ["vp2intersectd", "vp2intersectq"][w],
            [Mask, VSource, Rm(size)],
        ),
        (0x790, 9 | 13) => (["vpgatherdd", "vpgatherdq"][w], load),
        (0x791, 9 | 13) => (["vpgatherqd", "vpgatherqq"][w], load),
        (0x792, 9 | 13) => (["vgatherdps", "vgatherdpd"][w], load),
        (0x793, 9 | 13) => (["vgatherqps", "vgatherqpd"][w], load),
        (0x79a, 11) => ("v4fmaddps", full),
        (0x79b, 11) => ("v4fmaddss", full),
        (0x7a0, 9 | 13) => (["vpscatterdd", "vpscatterdq"][w], store),
        (0x7a1, 9 | 13) => (["vpscatterqd", "vpscatterqq"][w], store),
        (0x7a2, 9 | 13) => (["vscatterdps", "vscatterdpd"][w], store),
        (0x7a3, 9 | 13) => (["vscatterqps", "vscatterqpd"][w], store),
        (0x7aa, 11) => ("v4fnmaddps", full),
        (0x7ab, 11) => ("v4fnmaddss", full),
        (0x7c6 | 0x7c7, 9 | 13) => {
            let row = match subop {
                1 => 0,
                2 => 1,
                5 => 2,
                6 => 3,
                _ => return Err(Error::Unsupported),
            };
            (
                PREFETCH[row][(op as usize & 1) * 2 + w],
                [Rm(size), Empty, Empty],
            )
        }
        (0x7c8, 9 | 13) => (["vexp2ps", "vexp2pd"][w], unary),
        (0x7ca, 9 | 13) => (["vrcp28ps", "vrcp28pd"][w], unary),
        (0x7cb, 9 | 13) => (["vrcp28ss", "vrcp28sd"][w], full),
        (0x7cc, 9 | 13) => (["vrsqrt28ps", "vrsqrt28pd"][w], unary),
        (0x7cd, 9 | 13) => (["vrsqrt28ss", "vrsqrt28sd"][w], full),
        (0x7cf, 9) => ("vgf2p8mulb", full),
        (0x7dc, 9) => ("vaesenc", full),
        (0x7dd, 9) => ("vaesenclast", full),
        (0x7de, 9) => ("vaesdec", full),
        (0x7df, 9) => ("vaesdeclast", full),
        _ => return Err(Error::Unsupported),
    };
    Ok(Form {
        op,
        g,
        size,
        name,
        slots,
        subop,
    })
}
pub(super) fn requires(f: Form) -> u64 {
    let extension = match f.op {
        0x752 | 0x753 => AVX5124VNNIW,
        0x768 => AVX512VP2INTERSECT,
        0x79a | 0x79b | 0x7aa | 0x7ab => AVX5124FMAPS,
        0x7c6 | 0x7c7 => AVX512PF,
        0x7cf => GFNI,
        0x7dc..=0x7df => VAES,
        _ if er(f.op) => AVX512ER,
        _ => 0,
    };
    AVX512F
        | extension
        | if f.size != 64 && !scalar(f.op) {
            AVX512VL
        } else {
            0
        }
}
pub(super) fn memory_size(f: Form, mods: u64) -> u8 {
    if four(f.op) {
        16
    } else if vsib(f.op) || scalar(f.op) || mods & BROADCAST != 0 {
        if f.g & 4 != 0 { 8 } else { 4 }
    } else {
        f.size
    }
}
pub(super) fn validate(f: Form, p: Profile, mods: u64) -> Result<()> {
    let rc = evex::rc(mods);
    if mods & EVEX == 0
        || mods & (NDD | NF | REX2 | LOCK) != 0
        || mods & ZEROING != 0 && mods & MASK == 0
        || mods & MASK != 0 && matches!(f.op, 0x768 | 0x7dc..=0x7df)
        || vsib(f.op) && (mods & MASK == 0 || mods & ZEROING != 0 || address_bits(p, mods) == 16)
        || mods & BROADCAST != 0 && (scalar(f.op) || rc != 0 || !er(f.op) && f.op != 0x768)
        || rc != 0 && (rc != 5 || !er(f.op))
    {
        return Err(Error::Invalid);
    }
    Ok(())
}
pub(super) fn overlap(op: u16, ops: &[Operand<'_>]) -> bool {
    gather(op)
        && matches!(ops, [Operand::Reg(dst), Operand::Mem(m)]
        if matches!((Register::from_id(*dst), Register::from_id(m.index)),(Ok(d),Ok(index)) if d.index()==index.index()))
}
pub(super) fn check_memory(f: Form, ops: &[Operand<'_>], mods: u64) -> Result<()> {
    evex::check_memory(ops, mods)?;
    if (four(f.op) || vsib(f.op)) && !ops.iter().any(|a| matches!(a, Operand::Mem(_))) {
        return Err(Error::Invalid);
    }
    // Gather may resume after a fault. Its destination cannot alias the
    // VSIB index, including when those registers have different widths.
    if gather(f.op) {
        let [Operand::Reg(dst), Operand::Mem(m)] = ops else {
            return Err(Error::Operand);
        };
        Register::from_id(*dst)?;
        Register::from_id(m.index)?;
        if overlap(f.op, ops) {
            return Err(Error::Invalid);
        }
    }
    Ok(())
}
pub(super) fn effects(i: &Instruction<'_>) -> Effects {
    let op = forms::key(i.code);
    if prefetch(op) {
        return Effects::default();
    }
    let merge = i.modifiers & MASK != 0
        && i.modifiers & ZEROING == 0
        && matches!(i.operands[0], Operand::Reg(_));
    let mut effects = Effects {
        reads: (1u8 << i.operands().len()) - 1,
        writes: 1,
        ..Effects::default()
    };
    if !merge && !four(op) {
        effects.reads &= !1;
    }
    effects
}

/// Exact EVEX 0F38 forms. The encoded width is the larger of index
/// and data widths for gather/scatter, and 512 for prefetch.
#[cfg(feature = "encode")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Evex38(u8, u8, u8);
#[cfg(feature = "encode")]
impl Evex38 {
    /// `vp4dpwssd`, map 0F38 opcode 52h.
    pub const P4DPWSSD: Self = Self(0x52, 11, 0);
    /// `vp4dpwssds`, map 0F38 opcode 53h.
    pub const P4DPWSSDS: Self = Self(0x53, 11, 0);
    /// `vp2intersectd`, map 0F38 opcode 68h.
    pub const P2INTERSECTD: Self = Self(0x68, 11, 0);
    /// `vp2intersectq`, map 0F38 opcode 68h.
    pub const P2INTERSECTQ: Self = Self(0x68, 15, 0);
    /// `vpgatherdd`, map 0F38 opcode 90h.
    pub const PGATHERDD: Self = Self(0x90, 9, 0);
    /// `vpgatherdq`, map 0F38 opcode 90h.
    pub const PGATHERDQ: Self = Self(0x90, 13, 0);
    /// `vpgatherqd`, map 0F38 opcode 91h.
    pub const PGATHERQD: Self = Self(0x91, 9, 0);
    /// `vpgatherqq`, map 0F38 opcode 91h.
    pub const PGATHERQQ: Self = Self(0x91, 13, 0);
    /// `vgatherdps`, map 0F38 opcode 92h.
    pub const GATHERDPS: Self = Self(0x92, 9, 0);
    /// `vgatherdpd`, map 0F38 opcode 92h.
    pub const GATHERDPD: Self = Self(0x92, 13, 0);
    /// `vgatherqps`, map 0F38 opcode 93h.
    pub const GATHERQPS: Self = Self(0x93, 9, 0);
    /// `vgatherqpd`, map 0F38 opcode 93h.
    pub const GATHERQPD: Self = Self(0x93, 13, 0);
    /// `v4fmaddps`, map 0F38 opcode 9Ah.
    pub const V4FMADDPS: Self = Self(0x9a, 11, 0);
    /// `v4fmaddss`, map 0F38 opcode 9Bh.
    pub const V4FMADDSS: Self = Self(0x9b, 11, 0);
    /// `vpscatterdd`, map 0F38 opcode A0h.
    pub const PSCATTERDD: Self = Self(0xa0, 9, 0);
    /// `vpscatterdq`, map 0F38 opcode A0h.
    pub const PSCATTERDQ: Self = Self(0xa0, 13, 0);
    /// `vpscatterqd`, map 0F38 opcode A1h.
    pub const PSCATTERQD: Self = Self(0xa1, 9, 0);
    /// `vpscatterqq`, map 0F38 opcode A1h.
    pub const PSCATTERQQ: Self = Self(0xa1, 13, 0);
    /// `vscatterdps`, map 0F38 opcode A2h.
    pub const SCATTERDPS: Self = Self(0xa2, 9, 0);
    /// `vscatterdpd`, map 0F38 opcode A2h.
    pub const SCATTERDPD: Self = Self(0xa2, 13, 0);
    /// `vscatterqps`, map 0F38 opcode A3h.
    pub const SCATTERQPS: Self = Self(0xa3, 9, 0);
    /// `vscatterqpd`, map 0F38 opcode A3h.
    pub const SCATTERQPD: Self = Self(0xa3, 13, 0);
    /// `v4fnmaddps`, map 0F38 opcode AAh.
    pub const V4FNMADDPS: Self = Self(0xaa, 11, 0);
    /// `v4fnmaddss`, map 0F38 opcode ABh.
    pub const V4FNMADDSS: Self = Self(0xab, 11, 0);
    /// `vgatherpf0dps`, map 0F38 opcode C6h.
    pub const GATHERPF0DPS: Self = Self(0xc6, 9, 1);
    /// `vgatherpf1dps`, map 0F38 opcode C6h.
    pub const GATHERPF1DPS: Self = Self(0xc6, 9, 2);
    /// `vgatherpf0dpd`, map 0F38 opcode C6h.
    pub const GATHERPF0DPD: Self = Self(0xc6, 13, 1);
    /// `vgatherpf1dpd`, map 0F38 opcode C6h.
    pub const GATHERPF1DPD: Self = Self(0xc6, 13, 2);
    /// `vgatherpf0qps`, map 0F38 opcode C7h.
    pub const GATHERPF0QPS: Self = Self(0xc7, 9, 1);
    /// `vgatherpf1qps`, map 0F38 opcode C7h.
    pub const GATHERPF1QPS: Self = Self(0xc7, 9, 2);
    /// `vgatherpf0qpd`, map 0F38 opcode C7h.
    pub const GATHERPF0QPD: Self = Self(0xc7, 13, 1);
    /// `vgatherpf1qpd`, map 0F38 opcode C7h.
    pub const GATHERPF1QPD: Self = Self(0xc7, 13, 2);
    /// `vscatterpf0dps`, map 0F38 opcode C6h.
    pub const SCATTERPF0DPS: Self = Self(0xc6, 9, 5);
    /// `vscatterpf1dps`, map 0F38 opcode C6h.
    pub const SCATTERPF1DPS: Self = Self(0xc6, 9, 6);
    /// `vscatterpf0dpd`, map 0F38 opcode C6h.
    pub const SCATTERPF0DPD: Self = Self(0xc6, 13, 5);
    /// `vscatterpf1dpd`, map 0F38 opcode C6h.
    pub const SCATTERPF1DPD: Self = Self(0xc6, 13, 6);
    /// `vscatterpf0qps`, map 0F38 opcode C7h.
    pub const SCATTERPF0QPS: Self = Self(0xc7, 9, 5);
    /// `vscatterpf1qps`, map 0F38 opcode C7h.
    pub const SCATTERPF1QPS: Self = Self(0xc7, 9, 6);
    /// `vscatterpf0qpd`, map 0F38 opcode C7h.
    pub const SCATTERPF0QPD: Self = Self(0xc7, 13, 5);
    /// `vscatterpf1qpd`, map 0F38 opcode C7h.
    pub const SCATTERPF1QPD: Self = Self(0xc7, 13, 6);
    /// `vexp2ps`, map 0F38 opcode C8h.
    pub const EXP2PS: Self = Self(0xc8, 9, 0);
    /// `vexp2pd`, map 0F38 opcode C8h.
    pub const EXP2PD: Self = Self(0xc8, 13, 0);
    /// `vrcp28ps`, map 0F38 opcode CAh.
    pub const RCP28PS: Self = Self(0xca, 9, 0);
    /// `vrcp28pd`, map 0F38 opcode CAh.
    pub const RCP28PD: Self = Self(0xca, 13, 0);
    /// `vrcp28ss`, map 0F38 opcode CBh.
    pub const RCP28SS: Self = Self(0xcb, 9, 0);
    /// `vrcp28sd`, map 0F38 opcode CBh.
    pub const RCP28SD: Self = Self(0xcb, 13, 0);
    /// `vrsqrt28ps`, map 0F38 opcode CCh.
    pub const RSQRT28PS: Self = Self(0xcc, 9, 0);
    /// `vrsqrt28pd`, map 0F38 opcode CCh.
    pub const RSQRT28PD: Self = Self(0xcc, 13, 0);
    /// `vrsqrt28ss`, map 0F38 opcode CDh.
    pub const RSQRT28SS: Self = Self(0xcd, 9, 0);
    /// `vrsqrt28sd`, map 0F38 opcode CDh.
    pub const RSQRT28SD: Self = Self(0xcd, 13, 0);
    /// `vgf2p8mulb`, map 0F38 opcode CFh.
    pub const GF2P8MULB: Self = Self(0xcf, 9, 0);
    /// `vaesenc`, map 0F38 opcode DCh.
    pub const AESENC: Self = Self(0xdc, 9, 0);
    /// `vaesenclast`, map 0F38 opcode DDh.
    pub const AESENCLAST: Self = Self(0xdd, 9, 0);
    /// `vaesdec`, map 0F38 opcode DEh.
    pub const AESDEC: Self = Self(0xde, 9, 0);
    /// `vaesdeclast`, map 0F38 opcode DFh.
    pub const AESDECLAST: Self = Self(0xdf, 9, 0);

    /// Build the form with `bits` (128, 256 or 512), operands `ops` in
    /// Intel order and the decorators of `options`. Returns
    /// [`Error::Operand`] for another width, and an error for operands or
    /// decorators the form does not accept.
    pub fn build(
        self,
        p: Profile,
        bits: u16,
        ops: &[Operand<'_>],
        options: EvexOptions,
    ) -> Result<Instruction<'static>> {
        if !matches!(bits, 128 | 256 | 512) {
            return Err(Error::Operand);
        }
        construct::make_with_subop(
            p,
            0x700 | u16::from(self.0),
            self.1,
            (bits / 8) as u8,
            options.modifiers()?,
            ops,
            self.2,
        )
    }
}
