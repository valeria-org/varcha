//! Classic Power integer instructions. Operand slots follow ISA order, with
//! a base/index pair occupying one memory slot. Register masks below include
//! implicit second registers, consecutive ranges and address generation.
use super::*;
pub mod alu;
mod atomic;
#[cfg(feature = "asm")]
pub use atomic::atomic;
pub use atomic::{AtomicFunction, AtomicInfo, AtomicOp, atomic_info};
mod effects;
pub use effects::{Effects, effects};
mod forms;
pub(super) fn form(w: u32) -> Option<Form> {
    forms::lookup(w)
}
#[cfg(feature = "asm")]
mod assembly;
#[cfg(feature = "asm")]
pub use assembly::*;

/// Fixed fields and variable operand bits of a supported unprefixed form.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Encoding {
    /// Fixed opcode bit values in the logical 32-bit word.
    pub fixed_bits: u32,
    /// Mask selecting fixed opcode bits.
    pub fixed_mask: u32,
    /// Per-operand field bitmasks.
    pub operand_masks: [u32; 5],
}

/// Return the bit allocation for a form in this module. For MD and MDS
/// rotates a mask can include disjoint bits of a single encoded operand.
pub fn encoding(i: &Instruction<'_>) -> Option<Encoding> {
    if i.profile.target != Target::Power || i.profile.options & VLE != 0 {
        return None;
    }
    let f = form(i.code)?;
    (f.code == i.code).then(|| f.encoding())
}

#[derive(Clone, Copy)]
enum Field {
    T,
    A,
    B,
    RcGpr,
    Signed16,
    NiaHigh,
    U(u32, u32),
    Shift,
    Mask,
    Indexed(u16),
    Base,
    Displaced(u16, u32),
    Tbr,
}
use Field::*;

impl Field {
    fn mask(self) -> u32 {
        match self {
            T => 31 << 21,
            A | Base => 31 << 16,
            B => 31 << 11,
            RcGpr => 31 << 6,
            Signed16 => 65535,
            NiaHigh => 0x001f_ffc1,
            U(start, bits) => ((1 << bits) - 1) << start,
            Shift => 31 << 11 | 2,
            Mask => 63 << 5,
            Indexed(_) | Tbr => 1023 << 11,
            Displaced(_, shift) => 0x1f_ffff & (u32::MAX << shift),
        }
    }

    fn unpack(self, w: u32, ip: u64) -> Operand<'static> {
        let base = (w >> 16 & 31) as u16;
        match self {
            T => g(w >> 21),
            A => g(w >> 16),
            B => g(w >> 11),
            RcGpr => g(w >> 6),
            Signed16 => Signed(sign(w.into(), 16)),
            NiaHigh => {
                let d = w & 0xffc1 | (w >> 15 & 62);
                To(ip
                    .wrapping_add(4)
                    .wrapping_add_signed(sign(d.into(), 16) << 16))
            }
            U(start, _) => Imm(u64::from((w & self.mask()) >> start)),
            Shift => Imm(u64::from(w >> 11 & 31 | (w & 2) << 4)),
            Mask => Imm(u64::from(w >> 6 & 31 | w & 32)),
            Indexed(width) => Mem(Memory {
                base,
                index: (w >> 11 & 31) as u16,
                scale: 1,
                width,
                ..Memory::default()
            }),
            Base => Mem(Memory {
                base,
                ..Memory::default()
            }),
            Displaced(width, _) => Mem(Memory {
                base,
                width,
                displacement: sign(u64::from(w & self.mask()), 16),
                ..Memory::default()
            }),
            Tbr => Imm(u64::from(w >> 16 & 31 | w >> 6 & 992)),
        }
    }

    #[cfg(feature = "encode")]
    fn pack(self, op: Operand<'_>, ip: u64) -> Result<u32> {
        use encoder::{r, signed, u};
        Ok(match self {
            T => r(op)? << 21,
            A => r(op)? << 16,
            B => r(op)? << 11,
            RcGpr => r(op)? << 6,
            Signed16 => signed(encoder::si(op)?, 16)? as u32,
            NiaHigh => {
                let To(target) = op else {
                    return Err(Error::Operand);
                };
                let d = alu::high_delta(ip, target)? as u16 as u32;
                (d & 0xffc1) | (d & 62) << 15
            }
            U(start, bits) => u(op, bits)? << start,
            Shift => {
                let sh = u(op, 6)?;
                (sh & 31) << 11 | (sh & 32) >> 4
            }
            Mask => {
                let m = u(op, 6)?;
                (m & 31) << 6 | m & 32
            }
            Tbr => {
                let n = u(op, 10)?;
                (n & 31) << 16 | (n & 992) << 6
            }
            Indexed(_) | Base | Displaced(_, _) => {
                let Mem(m) = op else {
                    return Err(Error::Operand);
                };
                let ra = r(Reg(m.base))? << 16;
                match self {
                    Indexed(_) => ra | r(Reg(m.index))? << 11,
                    Displaced(_, shift) => {
                        if m.displacement & ((1 << shift) - 1) != 0 {
                            return Err(Error::Alignment);
                        }
                        ra | signed(m.displacement, 16)? as u32
                    }
                    _ => ra,
                }
            }
        })
    }
}

#[derive(Clone, Copy)]
enum Kind {
    Atomic(AtomicOp),
    Storage {
        load: bool,
        update: bool,
        reservation: bool,
    },
    Multiple(bool),
    String(bool),
    Logic,
    MoveField,
    FromCr,
    ToCr,
    FromXer,
    FromTime,
    Select,
    Compare,
    ByteCompare,
    SetField,
    SetBit,
    Rotate,
    Compute,
    Arithmetic(alu::Behavior),
    Sync,
    Barrier,
}
use Kind::*;

#[derive(Clone, Copy)]
pub(super) struct Form {
    code: u32,
    name: &'static str,
    fields: &'static [Field],
    kind: Kind,
    wide: bool,
    level: u64,
}

impl Form {
    fn encoding(self) -> Encoding {
        let mut info = Encoding {
            fixed_bits: self.code,
            fixed_mask: u32::MAX,
            operand_masks: [0; 5],
        };
        for (n, f) in self.fields.iter().enumerate() {
            info.operand_masks[n] = f.mask();
            info.fixed_mask &= !f.mask();
        }
        info
    }
    fn wide(mut self) -> Self {
        self.wide = true;
        self
    }
    fn since(mut self, level: u64) -> Self {
        self.level = level;
        self
    }
}

fn spec(code: u32, name: &'static str, fields: &'static [Field], kind: Kind) -> Form {
    Form {
        code,
        name,
        fields,
        kind,
        wide: false,
        level: 0,
    }
}

const P8: u64 = POWER8 | POWER9 | POWER10;
const P9: u64 = POWER9 | POWER10;

pub(super) fn pair_ok(w: u32, load: bool, indexed: bool) -> Result<()> {
    let t = w >> 21 & 31;
    if t & 1 != 0 || load && (t == w >> 16 & 31 || indexed && t == w >> 11 & 31) {
        return Err(Error::Invalid);
    }
    Ok(())
}

pub(super) fn pair(i: &mut Instruction<'_>, w: u32, load: bool, indexed: bool) -> Result<()> {
    pair_ok(w, load, indexed)?;
    i.modifiers |= GPR_PAIR;
    Ok(())
}

pub(super) fn recognize(p: Profile, w: u32, f: Form) -> Result<PowerHead> {
    if (f.wide && p.mode != 64) || (f.level != 0 && p.options & f.level == 0) {
        return Err(Error::Unsupported);
    }
    let mut fixed = w;
    for field in f.fields {
        fixed &= !field.mask();
    }
    if fixed != f.code {
        return Err(Error::Invalid);
    }
    let t = w >> 21 & 31;
    let a = w >> 16 & 31;
    let b = w >> 11 & 31;
    let mut available = true;
    let mut op_count = f.fields.len() as u8;
    match f.kind {
        Atomic(op) => {
            available = AtomicFunction::from_code(op, b as u8).is_some();
        }
        Storage {
            load,
            update,
            reservation,
        } => {
            if update && (a == 0 || load && a == t) {
                return Err(Error::Invalid);
            }
            if matches!(f.fields.get(1), Some(Indexed(128) | Displaced(128, _))) {
                pair_ok(w, load, reservation)?;
            }
        }
        String(load) | Multiple(load) => {
            if p.options & LITTLE_ENDIAN != 0 {
                return Err(Error::Unsupported);
            }
            if matches!(f.fields[1], Indexed(_)) {
                if load && (a == t || b == t) {
                    return Err(Error::Invalid);
                }
            } else {
                let count = if matches!(f.kind, Multiple(_)) {
                    (32 - t) * 4
                } else if b == 0 {
                    32
                } else {
                    b
                };
                if load && range(t, count.div_ceil(4)) & (1 << a) != 0 {
                    return Err(Error::Invalid);
                }
            }
        }
        FromTime => {
            let tbr = (w >> 16 & 31) | (w >> 6 & 992);
            if !matches!(tbr, 268 | 269) {
                return Err(Error::Unsupported);
            }
        }
        Compare => {
            if t & 1 != 0 && p.mode != 64 {
                return Err(Error::Unsupported);
            }
        }
        Arithmetic(_) | Compute => {
            available = !alu::reserved(f, w);
        }
        Sync => match (t, a) {
            (0, 0) => op_count = 0,
            (1 | 2 | 4 | 5, 0) | (1, 1) | (0, 2 | 3) => {}
            _ => return Err(Error::Invalid),
        },
        _ => {}
    }
    Ok(PowerHead {
        code: f.code,
        flow: Flow::Next,
        available,
        op_count,
    })
}

pub(super) fn decode(i: &mut Instruction<'_>, w: u32, f: Form) -> Result<()> {
    if (f.wide && i.profile.mode != 64) || (f.level != 0 && i.profile.options & f.level == 0) {
        return Err(Error::Unsupported);
    }
    let mut fixed = w;
    for (field, op) in f.fields.iter().zip(&mut i.operands) {
        *op = field.unpack(w, i.ip);
        fixed &= !field.mask();
    }
    if fixed != f.code {
        return Err(Error::Invalid);
    }
    i.code = f.code;
    i.mnemonic = f.name;
    apply(i, w, f)
}

#[cfg(feature = "encode")]
pub(super) fn encode(i: &Instruction<'_>, ip: u64, f: Form) -> Result<u32> {
    if f.code != i.code {
        return Err(Error::Operand);
    }
    // Retain the original no-operand spelling of the full barrier.
    if matches!(f.kind, Sync) && i.operands().is_empty() {
        return Ok(f.code);
    }
    let mut w = f.code;
    for (&field, &op) in f.fields.iter().zip(&i.operands) {
        w |= field.pack(op, ip)?;
    }
    if let Atomic(op) = f.kind
        && (!i.available || AtomicFunction::from_code(op, (w >> 11 & 31) as u8).is_none())
    {
        return Err(Error::Invalid);
    }
    if matches!(f.kind, Arithmetic(_)) && (!i.available || alu::reserved(f, w)) {
        return Err(Error::Invalid);
    }
    Ok(w)
}

// FXM bit seven names CR0, the high nibble of the condition register.
fn expand_mask(mask: u32) -> u32 {
    let mut result = 0;
    for n in 0..8 {
        if mask & (1 << n) != 0 {
            result |= 15 << (4 * n)
        }
    }
    result
}

fn apply(i: &mut Instruction<'_>, w: u32, f: Form) -> Result<()> {
    let kind = f.kind;
    let t = w >> 21 & 31;
    let a = w >> 16 & 31;
    let b = w >> 11 & 31;
    let x = w >> 1 & 1023;
    let cr = |bit| 0x8000_0000u32 >> bit;
    let field = |bits| CR0 >> (bits & 28);
    let access = match kind {
        Atomic(op) => atomic::apply(i, op, w),
        Storage {
            load,
            update,
            reservation,
        } => {
            // Book III §5.4.1 groups the eight CIX operations in the
            // final eight rows of extended-opcode column 21.
            if w >> 26 == 31 && x >= 789 && x & 31 == 21 {
                i.modifiers |= CACHE_INHIBITED;
            }
            if update {
                if a == 0 || load && a == t {
                    return Err(Error::Invalid);
                }
                i.modifiers |= WRITEBACK;
            } else if a == 0 {
                i.modifiers |= ZERO_BASE;
            }
            if matches!(i.operands[1], Mem(m) if m.width==128) {
                pair(i, w, load, reservation)?;
            }
            if reservation {
                i.modifiers |= WRITE_RESERVATION;
                if !load {
                    i.modifiers |= READ_RESERVATION | CONDITIONAL_STORE;
                    record(i);
                    i.effects.cleared = 0xc000_0000;
                    // A mismatched reservation within the same aligned
                    // z-byte block can leave EQ undefined, even if a store
                    // is performed. Book II pp. 1018–1022.
                    i.effects.undefined = 0x2000_0000;
                }
            }
            if load { (2, 1) } else { (1, 2) }
        }
        String(load) | Multiple(load) => {
            // Power ISA 3.1C Book I pp. 68-71 excludes LE execution.
            if i.profile.options & LITTLE_ENDIAN != 0 {
                return Err(Error::Unsupported);
            }
            if a == 0 {
                i.modifiers |= ZERO_BASE
            }
            let Mem(mut m) = i.operands[1] else {
                return Err(Error::Operand);
            };
            let count = if matches!(kind, Multiple(_)) {
                (32 - t) * 4
            } else if m.scale == 1 {
                i.modifiers |= READ_XER;
                // XER[57:63] is unknown. Use the maximum transfer width.
                if load && (a == t || b == t) {
                    return Err(Error::Invalid);
                }
                127
            } else if b == 0 {
                32
            } else {
                b
            };
            if load && m.scale == 0 && range(t, count.div_ceil(4)) & (1 << a) != 0 {
                return Err(Error::Invalid);
            }
            m.width = (count * 8) as u16;
            i.operands[1] = Mem(m);
            if load { (2, 1) } else { (1, 2) }
        }
        Logic => {
            i.effects.read = cr(a) | cr(b);
            i.effects.written = cr(t);
            if a == b {
                match x {
                    129 | 193 => i.effects.cleared = cr(t),
                    289 | 417 => i.effects.set = cr(t),
                    _ => {}
                }
            }
            (0, 0)
        }
        MoveField => {
            i.effects.read = field(a);
            i.effects.written = field(t);
            (0, 0)
        }
        FromCr | ToCr => {
            let mask = w >> 12 & 255;
            if w & (1 << 20) != 0 && !mask.is_power_of_two() {
                // Book I pp. 129–130 specify an undefined result rather than
                // a malformed instruction. Neither source contributes a
                // defined value. Expose RT through integer::effects.
                if matches!(kind, FromCr) {
                    (0, 1)
                } else {
                    i.effects.undefined = u32::MAX;
                    i.effects.written = u32::MAX;
                    (0, 0)
                }
            } else if matches!(kind, FromCr) {
                i.effects.read = if w & (1 << 20) == 0 {
                    u32::MAX
                } else {
                    expand_mask(mask)
                };
                (0, 1)
            } else {
                i.effects.written = expand_mask(mask);
                (2, 0)
            }
        }
        FromXer => {
            i.modifiers |= READ_XER;
            i.effects.written = field(t);
            (0, 0)
        }
        FromTime => {
            if !matches!(i.operands[1], Imm(268 | 269)) {
                return Err(Error::Unsupported);
            }
            i.modifiers |= READ_TIME_BASE;
            (0, 1)
        }
        Select => {
            i.effects.read = cr(w >> 6 & 31);
            if a == 0 {
                i.modifiers |= ZERO_BASE;
            }
            (if a == 0 { 4 } else { 6 }, 1)
        }
        Compare | ByteCompare => {
            i.effects.written = field(t);
            if matches!(kind, Compare) {
                if t & 1 != 0 && i.profile.mode != 64 {
                    return Err(Error::Unsupported);
                }
                i.modifiers |= READ_XER;
            } else {
                i.effects.cleared = 0xb000_0000 >> (t & 28);
            }
            (if x == 224 { 6 } else { 12 }, 0)
        }
        SetField | SetBit => {
            i.effects.read = if matches!(kind, SetField) {
                0xc000_0000 >> (a & 28)
            } else {
                cr(a)
            };
            (0, 1)
        }
        Arithmetic(_) | Compute => alu::apply(i, w, f),
        Rotate => {
            if w & 1 != 0 {
                record(i)
            }
            let mut reads = if matches!(i.operands[2], Reg(_)) {
                6
            } else {
                2
            };
            if w & 28 == 12 {
                reads |= 1
            }
            (reads, 1)
        }
        Sync => {
            match (t, a) {
                (0, 0) => i.operands = [Operand::None; 5],
                // Pre-3.1 cores execute the fallback barriers in Book II
                // Figure 4.4. Keep both encoded operands for reassembly.
                (1 | 2 | 4 | 5, 0) | (1, 1) | (0, 2 | 3) => {}
                _ => return Err(Error::Invalid),
            }
            (0, 0)
        }
        Barrier => (0, 0),
    };
    (i.effects.reads, i.effects.writes) = access;
    Ok(())
}

#[cfg(feature = "asm")]
pub(crate) fn select_code(name: &str) -> Option<u32> {
    let x = |xo: u32| 31 << 26 | xo << 1;
    let xl = |xo: u32| 19 << 26 | xo << 1;
    Some(match name {
        "lbzx" => x(87),
        "lbzux" => x(119),
        "lhzx" => x(279),
        "lhzux" => x(311),
        "lhax" => x(343),
        "lhaux" => x(375),
        "lwzx" => x(23),
        "lwzux" => x(55),
        "lwax" => x(341),
        "lwaux" => x(373),
        "ldx" => x(21),
        "ldux" => x(53),
        "stbx" => x(215),
        "stbux" => x(247),
        "sthx" => x(407),
        "sthux" => x(439),
        "stwx" => x(151),
        "stwux" => x(183),
        "stdx" => x(149),
        "stdux" => x(181),
        "lhbrx" => x(790),
        "sthbrx" => x(918),
        "lwbrx" => x(534),
        "stwbrx" => x(662),
        "ldbrx" => x(532),
        "stdbrx" => x(660),
        "lbzcix" => x(853),
        "lhzcix" => x(821),
        "lwzcix" => x(789),
        "ldcix" => x(885),
        "stbcix" => x(981),
        "sthcix" => x(949),
        "stwcix" => x(917),
        "stdcix" => x(1013),
        "lbarx" => x(52),
        "lharx" => x(116),
        "lwarx" => x(20),
        "ldarx" => x(84),
        "lqarx" => x(276),
        "stbcx." => x(694) | 1,
        "sthcx." => x(726) | 1,
        "stwcx." => x(150) | 1,
        "stdcx." => x(214) | 1,
        "stqcx." => x(182) | 1,
        "rldicl" => 30 << 26,
        "rldicl." => 30 << 26 | 1,
        "rldicr" => 30 << 26 | 4,
        "rldicr." => 30 << 26 | 5,
        "rldic" => 30 << 26 | 8,
        "rldic." => 30 << 26 | 9,
        "rldimi" => 30 << 26 | 12,
        "rldimi." => 30 << 26 | 13,
        "rldcl" => 30 << 26 | 16,
        "rldcl." => 30 << 26 | 17,
        "rldcr" => 30 << 26 | 18,
        "rldcr." => 30 << 26 | 19,
        "mcrf" => xl(0),
        "crnor" => xl(33),
        "crandc" => xl(129),
        "crxor" => xl(193),
        "crnand" => xl(225),
        "crand" => xl(257),
        "creqv" => xl(289),
        "crorc" => xl(417),
        "cror" => xl(449),
        "lwat" => AtomicOp::Lwat.code(),
        "ldat" => AtomicOp::Ldat.code(),
        "stwat" => AtomicOp::Stwat.code(),
        "stdat" => AtomicOp::Stdat.code(),
        "cmp" => x(0),
        "cmpl" => x(32),
        "cmprb" => x(192),
        "cmpeqb" => x(224),
        "setb" => x(128),
        "setbc" => x(384),
        "setbcr" => x(416),
        "setnbc" => x(448),
        "setnbcr" => x(480),
        "mcrxrx" => x(576),
        "isel" => x(15),
        "mfcr" => x(19),
        "mfocrf" => x(19) | 1 << 20,
        "mtcrf" => x(144),
        "mtocrf" => x(144) | 1 << 20,
        "mftb" => x(371),
        "lswx" => x(533),
        "lswi" => x(597),
        "stswx" => x(661),
        "stswi" => x(725),
        "sync" => x(598),
        "eieio" => x(854),
        "lmw" => 46 << 26,
        "stmw" => 47 << 26,
        "lq" => 56 << 26,
        "stq" => 62 << 26 | 2,
        _ => return None,
    })
}

fn range(first: u32, count: u32) -> u32 {
    (u32::MAX >> (32 - count)).rotate_left(first)
}
