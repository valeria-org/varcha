//! AltiVec (VMX) and VSX. The two facilities share a 64-register backing file.
//! Unprefixed identities are the fixed bits from Power ISA 3.1C, Appendix E.
use super::*;
mod effects;
pub mod mma;
pub use effects::{Effects, effects};
mod prefix;
mod transfer;
mod vmx;
mod vsx;
pub(super) use prefix::decode as decode_prefix;
#[cfg(feature = "encode")]
pub(super) use prefix::encode as encode_prefix;
#[cfg(feature = "asm")]
mod assembly;
#[cfg(feature = "asm")]
pub use assembly::*;

/// Earliest supported vector facility containing an operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Level {
    /// AltiVec / VMX (Power ISA 2.03).
    Vmx,
    /// Vector-Scalar Extension (Power ISA 2.06).
    Vsx,
    /// Power ISA 2.07 vector extensions.
    Power8,
    /// Power ISA 3.0 / 3.0B vector extensions.
    Power9,
    /// Power ISA 3.1 vector, prefixed, and MMA extensions.
    Power10,
}
use Level::{Power8 as P8, Power9 as P9, Power10 as P10, Vmx, Vsx};
fn level(p: Profile) -> Option<Level> {
    Some(if p.options & POWER10 != 0 {
        P10
    } else if p.options & POWER9 != 0 {
        P9
    } else if p.options & POWER8 != 0 {
        P8
    } else if p.options & VSX != 0 {
        Vsx
    } else if p.options & VMX != 0 {
        Vmx
    } else {
        return None;
    })
}
/// Return the earliest supported facility for this instruction.
pub fn required(i: &Instruction<'_>) -> Option<Level> {
    identified(i).map(|d| d.level)
}

/// Bit positions in logical 32-bit words, independent of byte order.
/// The prefix fields are zero for an unprefixed instruction. The others
/// describe the suffix or a single unprefixed word.
/// A split VSR field includes its extension bit. A memory field includes
/// the base and index or displacement. Unused operands have a zero mask.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Encoding {
    /// Mask of fixed opcode bits in the suffix (or single word).
    pub fixed_mask: u32,
    /// Expected value of bits selected by `fixed_mask`.
    pub fixed_bits: u32,
    /// Per-operand field bitmasks in the suffix (or single word).
    pub operand_masks: [u32; 5],
    /// Mask of fixed opcode bits in the prefix word (zero if unprefixed).
    pub prefix_fixed_mask: u32,
    /// Expected value of bits selected by `prefix_fixed_mask`.
    pub prefix_fixed_bits: u32,
    /// Per-operand field bitmasks in the prefix word.
    pub prefix_operand_masks: [u32; 5],
}

/// Return the per-operand masks and fixed bits. For unprefixed instructions
/// the bits under `fixed_mask` equal `i.code`, including optional Rc.
pub fn encoding(i: &Instruction<'_>) -> Option<Encoding> {
    let d = identified(i)?;
    let mut fixed_mask = !0;
    let (prefix_fixed_bits, fixed_bits) = prefix::fixed(d.code);
    let mut prefix_fixed_mask = if prefix_fixed_bits == 0 { 0 } else { !0 };
    let mut operand_masks = [0; 5];
    let mut prefix_operand_masks = [0; 5];
    for (n, field) in d.fields.iter().enumerate() {
        operand_masks[n] = field.mask();
        fixed_mask &= !operand_masks[n];
        prefix_operand_masks[n] = field.prefix_mask();
        prefix_fixed_mask &= !prefix_operand_masks[n];
    }
    Some(Encoding {
        fixed_mask,
        fixed_bits,
        operand_masks,
        prefix_fixed_mask,
        prefix_fixed_bits,
        prefix_operand_masks,
    })
}

/// Construct v0 through v31 using architectural numbers.
pub fn vr(n: u8) -> Result<Operand<'static>> {
    if n < 32 {
        Ok(Reg(VR + u16::from(n)))
    } else {
        Err(Error::Operand)
    }
}
/// Construct vs0 through vs63 using architectural numbers.
pub fn vsr(n: u8) -> Result<Operand<'static>> {
    if n < 64 {
        Ok(Reg(VSR + u16::from(n)))
    } else {
        Err(Error::Operand)
    }
}
/// Index into the shared VSR mask, including overlapping FPR and VR views.
pub const fn vsr_index(id: u16) -> Option<u8> {
    match id {
        FPR..=127 => Some((id - FPR) as u8),
        VSR..=191 => Some((id - VSR) as u8),
        _ => None,
    }
}

// T, A, B and C denote conventional five-bit VMX fields. X fields also
// include the separate high bits in the extended opcode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Field {
    T,
    A,
    B,
    C,
    Gt,
    Ga,
    Gb,
    Gc,
    Xt,
    Xa,
    Xb,
    Xc,
    Bf,
    U(u8, u8),
    Sim,
    ByteMask,
    ClassMask,
    Indexed(u16),
    Base,
    D(u16, u8),
    DqT,
    Pair,
    PxT(u8),
    PxImm(u8),
    At,
    PxU(u8, u8),
    Long(u16),
}
use Field::*;
const V3: &[Field] = &[T, A, B];
const X3: &[Field] = &[Xt, Xa, Xb];
const X2: &[Field] = &[Xt, Xb];

#[derive(Clone, Copy)]
pub(super) struct Recipe {
    code: u32,
    level: Level,
    name: &'static str,
    fields: &'static [Field],
    flags: u8,
}
const ACC: u8 = 1;
const SAT: u8 = 2;
const FLOAT: u8 = 4;
const REC: u8 = 8;
const STORE: u8 = 16;
const ADDR: u8 = 32;
const STATUS: u8 = 64;
fn form(
    code: u32,
    level: Level,
    name: &'static str,
    fields: &'static [Field],
    flags: u8,
) -> Recipe {
    Recipe {
        code,
        level,
        name,
        fields,
        flags,
    }
}
fn compare(
    w: u32,
    code: u32,
    level: Level,
    names: [&'static str; 2],
    fields: &'static [Field],
    flags: u8,
) -> Recipe {
    let rc = w & 0x400;
    form(
        code | rc,
        level,
        names[(rc >> 10) as usize],
        fields,
        flags | if rc != 0 { REC } else { 0 },
    )
}

pub(super) fn recipe(w: u32) -> Option<Recipe> {
    match w >> 26 {
        1 if w >> 24 == 7 => mma::masked(w),
        1 => prefix::lookup(w),
        4 => vmx::lookup(w),
        60 => vsx::lookup(w),
        31 if w & 0x7fe == 177 << 1 => mma::transfer(w),
        59 => mma::outer(w, false),
        31 | 6 | 57 | 61 => transfer::lookup(w),
        _ => None,
    }
}
fn identified(i: &Instruction<'_>) -> Option<Recipe> {
    if i.profile.target != Target::Power || i.profile.options & VLE != 0 {
        return None;
    }
    recipe(i.code).filter(|r| r.code == i.code && level(i.profile) >= Some(r.level))
}

impl Field {
    // Bit masks double as reserved-field checks, independent of the assembler.
    fn mask(self) -> u32 {
        match self {
            T | Gt | Pair => 31 << 21,
            A | Ga => 31 << 16,
            B | Gb => 31 << 11,
            C | Gc => 31 << 6,
            Xt => 31 << 21 | 1,
            Xa => 31 << 16 | 4,
            Xb => 31 << 11 | 2,
            Xc => 31 << 6 | 8,
            Bf | At => 7 << 23,
            U(s, n) => ((1 << n) - 1) << s,
            Sim => 31 << 16,
            ByteMask => 0x1f_ffc1,
            ClassMask => 31 << 16 | 0x44,
            Indexed(_) => 0x1f_f800,
            Base => 31 << 16,
            D(_, shift) => 0x1f_ffff << shift & 0x1f_ffff,
            DqT => 31 << 21 | 8,
            PxT(bit) => 31 << 21 | 1 << bit,
            PxImm(32) => 0xffff,
            PxImm(_) | PxU(_, _) => 0,
            Long(_) => 0x1f_ffff,
        }
    }
    fn prefix_mask(self) -> u32 {
        match self {
            PxImm(32) => 0xffff,
            PxImm(n) => (1 << n) - 1,
            PxU(s, n) => ((1 << n) - 1) << s,
            Long(_) => 0x3ffff,
            _ => 0,
        }
    }
    fn decode(self, w: u32, pfx: u32, ip: u64) -> Operand<'static> {
        let v = |shift: u32| Reg(VR + ((w >> shift) & 31) as u16);
        let x =
            |shift: u32, bit: u32| Reg(VSR + (((w >> shift) & 31) | ((w >> bit) & 1) << 5) as u16);
        match self {
            T => v(21),
            A => v(16),
            B => v(11),
            C => v(6),
            Gt => g(w >> 21),
            Ga => g(w >> 16),
            Gb => g(w >> 11),
            Gc => g(w >> 6),
            Xt => x(21, 0),
            Xa => x(16, 2),
            Xb => x(11, 1),
            Xc => x(6, 3),
            DqT => x(21, 3),
            Pair => Reg(VSR + ((w >> 21 & 30) | (w >> 21 & 1) << 5) as u16),
            Bf => Imm((w >> 23 & 7).into()),
            At => Reg(crate::ACC + ((w >> 23) & 7) as u16),
            U(s, _) => Imm(((w & self.mask()) >> s).into()),
            Sim => Signed(sign((w >> 16).into(), 5)),
            ByteMask => Imm(u64::from((w & 0xffc0) | (w >> 15 & 62) | (w & 1))),
            ClassMask => Imm(u64::from((w >> 16 & 31) | (w & 4) << 3 | w & 64)),
            Indexed(width) => Mem(Memory {
                base: (w >> 16 & 31) as u16,
                index: (w >> 11 & 31) as u16,
                scale: 1,
                width,
                ..Memory::default()
            }),
            Base => Mem(Memory {
                base: (w >> 16 & 31) as u16,
                width: 128,
                ..Memory::default()
            }),
            D(width, _) => Mem(displacement(w & self.mask(), width, false)),
            PxT(bit) => x(21, bit.into()),
            PxImm(32) => Imm(u64::from(pfx << 16 | w & 65535)),
            PxImm(_) => Imm(u64::from(pfx & self.prefix_mask())),
            PxU(s, _) => Imm(u64::from((pfx & self.prefix_mask()) >> s)),
            Long(width) => {
                let pc = pfx & 1 << 20 != 0;
                let d = sign((u64::from(pfx & 0x3ffff) << 16) | u64::from(w & 65535), 34);
                Mem(Memory {
                    base: if pc { PC } else { (w >> 16 & 31) as u16 },
                    width,
                    displacement: if pc { 0 } else { d },
                    target: pc.then_some(ip.wrapping_add_signed(d)),
                    ..Memory::default()
                })
            }
        }
    }
    #[cfg(feature = "encode")]
    fn encode(self, o: Operand<'_>) -> Result<u32> {
        use super::encoder::{r, signed, u};
        let reg = |lo: u16, count: u16| match o {
            Reg(n) if (lo..lo + count).contains(&n) => Ok(u32::from(n - lo)),
            _ => Err(Error::Operand),
        };
        let x = |s: u32, k: u32| -> Result<u32> {
            let n = reg(VSR, 64)?;
            Ok((n & 31) << s | (n >> 5) << k)
        };
        Ok(match self {
            T => reg(VR, 32)? << 21,
            A => reg(VR, 32)? << 16,
            B => reg(VR, 32)? << 11,
            C => reg(VR, 32)? << 6,
            Gt => r(o)? << 21,
            Ga => r(o)? << 16,
            Gb => r(o)? << 11,
            Gc => r(o)? << 6,
            Xt => x(21, 0)?,
            Xa => x(16, 2)?,
            Xb => x(11, 1)?,
            Xc => x(6, 3)?,
            DqT => x(21, 3)?,
            Pair => {
                let n = reg(VSR, 64)?;
                if n & 1 != 0 {
                    return Err(Error::Operand);
                }
                ((n & 30) | (n >> 5)) << 21
            }
            Bf => u(o, 3)? << 23,
            At => reg(crate::ACC, 8)? << 23,
            U(s, n) => u(o, n.into())? << s,
            Sim => {
                let Signed(n) = o else {
                    return Err(Error::Operand);
                };
                (signed(n, 5)? as u32) << 16
            }
            ByteMask => {
                let n = u(o, 16)?;
                n & 0xffc1 | (n & 62) << 15
            }
            ClassMask => {
                let n = u(o, 7)?;
                (n & 31) << 16 | (n & 32) >> 3 | n & 64
            }
            PxT(bit) => x(21, bit.into())?,
            PxImm(_) | PxU(_, _) | Long(_) => return Err(Error::Operand),
            Indexed(_) | Base | D(_, _) => {
                let Mem(m) = o else {
                    return Err(Error::Operand);
                };
                let bits = match self {
                    Indexed(_) => r(Reg(m.index))? << 11,
                    D(_, shift) => {
                        if m.displacement & ((1 << shift) - 1) != 0 {
                            return Err(Error::Alignment);
                        }
                        signed(m.displacement, 16)? as u32
                    }
                    _ => 0,
                };
                r(Reg(m.base))? << 16 | bits
            }
        })
    }
}

pub(super) fn is_prefixed(prefix: u32, w: u32) -> bool {
    prefix::classify(prefix, w).is_some()
}

pub(super) fn recognize(p: Profile, w: u32, d: Recipe) -> Option<Result<PowerHead>> {
    if d.fields.first() == Some(&At) {
        return None;
    }
    if level(p) < Some(d.level) {
        return Some(Err(Error::Unsupported));
    }
    match d.code {
        0xf000_0728 | 0xf000_072a | 0xf000_0768 | 0xf000_076a if w >> 16 & 31 > 3 => {
            return Some(Err(Error::Invalid));
        }
        0xf01f_02d0 if !matches!(w >> 11 & 31, 1..=9 | 16..=24) => {
            return Some(Err(Error::Invalid));
        }
        _ => {}
    }
    let mut fixed = w;
    for field in d.fields {
        fixed &= !field.mask();
    }
    if fixed != d.code {
        return Some(Err(Error::Invalid));
    }
    Some(Ok(PowerHead {
        code: d.code,
        flow: Flow::Next,
        available: true,
        op_count: d.fields.len() as u8,
    }))
}

pub(super) fn decode(i: &mut Instruction<'_>, w: u32, d: Recipe) -> Result<()> {
    decode_parts(i, 0, w, d)
}

fn decode_parts(i: &mut Instruction<'_>, pfx: u32, w: u32, d: Recipe) -> Result<()> {
    if level(i.profile) < Some(d.level) {
        return Err(Error::Unsupported);
    }
    // Book I reserves unused xxgenpcv* and lxvkq selectors even though
    // the encoded operand spans five bits in the opcode table.
    match d.code {
        0xf000_0728 | 0xf000_072a | 0xf000_0768 | 0xf000_076a if w >> 16 & 31 > 3 => {
            return Err(Error::Invalid);
        }
        0xf01f_02d0 if !matches!(w>>11&31,1..=9|16..=24) => return Err(Error::Invalid),
        _ => {}
    }
    let mut fixed = w;
    let mut pfx_fixed = pfx;
    i.code = d.code;
    i.mnemonic = d.name;
    for (n, &field) in d.fields.iter().enumerate() {
        fixed &= !field.mask();
        pfx_fixed &= !field.prefix_mask();
        let value = field.decode(w, pfx, i.ip);
        i.operands[n] = value;
        let bit = 1 << n;
        match value {
            Reg(_) | Mem(_) => {
                let dst = if d.flags & STORE != 0 {
                    matches!(value, Mem(_))
                } else {
                    n == 0
                };
                let zero = matches!(value, Mem(Memory { base: 0, .. }))
                    || (d.flags & ADDR != 0 && field == Ga && value == Reg(0));
                if zero {
                    i.modifiers |= ZERO_BASE
                }
                if dst {
                    i.effects.writes |= bit
                }
                if (!dst || d.flags & ACC != 0) && !(zero && field == Ga) {
                    i.effects.reads |= bit
                }
            }
            Imm(bf) if field == Bf => i.effects.written |= CR0 >> (bf * 4),
            _ => {}
        }
    }
    if (pfx_fixed, fixed) != prefix::fixed(d.code) {
        return Err(Error::Invalid);
    }
    if d.fields.first() == Some(&At) && mma::details(i, d).is_none() {
        return Err(Error::Invalid);
    }
    if d.flags & REC != 0 {
        i.modifiers |= RECORD;
        i.effects.written |= CR6;
    }
    effects::modifiers(i, d);
    Ok(())
}

#[cfg(feature = "asm")]
pub(crate) fn select_code(name: &str) -> Option<u32> {
    match name {
        "plxsd" => return Some(prefix::storage(42)),
        "plxssp" => return Some(prefix::storage(43)),
        "pstxsd" => return Some(prefix::storage(46)),
        "pstxssp" => return Some(prefix::storage(47)),
        "plxv" => return Some(prefix::storage(50)),
        "pstxv" => return Some(prefix::storage(54)),
        "plxvp" => return Some(prefix::storage(58)),
        "pstxvp" => return Some(prefix::storage(62)),
        "xxsplti32dx" => return Some(prefix::rr(32, 0)),
        "xxspltidp" => return Some(prefix::rr(32, 2)),
        "xxspltiw" => return Some(prefix::rr(32, 3)),
        "xxblendvb" => return Some(prefix::rr(33, 0)),
        "xxblendvh" => return Some(prefix::rr(33, 1)),
        "xxblendvw" => return Some(prefix::rr(33, 2)),
        "xxblendvd" => return Some(prefix::rr(33, 3)),
        "xxpermx" => return Some(prefix::rr(34, 0)),
        "xxeval" => return Some(prefix::rr(34, 1)),
        _ => {}
    }
    for sel in [0u32, 1, 3] {
        if let Some(d) = mma::transfer(31 << 26 | 177 << 1 | sel << 16)
            && d.name == name
        {
            return Some(d.code);
        }
    }
    for masked in [false, true] {
        for xo in 0..256u32 {
            if let Some(d) = mma::outer(59 << 26 | xo << 3, masked)
                && d.name == name
            {
                return Some(d.code);
            }
        }
    }
    for w in [
        6 << 26,
        6 << 26 | 1,
        57 << 26 | 2,
        57 << 26 | 3,
        61 << 26 | 2,
        61 << 26 | 3,
        61 << 26 | 1,
        61 << 26 | 5,
    ] {
        if let Some(d) = transfer::lookup(w)
            && d.name == name
        {
            return Some(d.code);
        }
    }
    for k in (0..2048u32).step_by(2) {
        if let Some(d) = transfer::lookup(31 << 26 | k)
            && d.name == name
        {
            return Some(d.code);
        }
    }
    for k in 0..2048u32 {
        let subs: &[u32] = if k & 1023 == 0x00d {
            &[0, 1, 2, 3]
        } else if matches!(k, 0x602 | 0x642 | 0x581) {
            &[
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 16, 17, 18, 19, 20, 24, 25, 26, 27, 28,
                29, 30, 31,
            ]
        } else {
            &[0]
        };
        for &sub in subs {
            if let Some(d) = vmx::lookup(4 << 26 | sub << 16 | k)
                && d.name == name
            {
                return Some(d.code);
            }
        }
    }
    for k in 0..2048u32 {
        let subs: &[u32] = if matches!(k & !1, 0x2d0) {
            &[0, 31]
        } else if matches!(k, 0x56c | 0x76c) {
            &[0, 1, 2, 7, 8, 9, 15, 16, 17, 23, 24, 25, 31]
        } else {
            &[0]
        };
        for &sub in subs {
            if let Some(d) = vsx::lookup(60 << 26 | sub << 16 | k)
                && d.name == name
            {
                return Some(d.code);
            }
        }
    }
    None
}

#[cfg(feature = "encode")]
pub(super) fn encode(i: &Instruction<'_>, d: Recipe) -> Result<u32> {
    if level(i.profile) < Some(d.level) {
        return Err(Error::Unsupported);
    }
    if i.code != d.code || i.operands().len() != d.fields.len() {
        return Err(Error::Operand);
    }
    let mut word = d.code;
    for (field, &value) in d.fields.iter().zip(&i.operands) {
        word |= field.encode(value)?;
    }
    Ok(word)
}
