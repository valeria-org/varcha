//! A64 base integer loads and stores, pairs and prefetch hints.
//!
//! The form ID contains the fixed bits, including the register extension
//! and scale selector. Indexed byte forms preserve the distinction between
//! an omitted shift and an explicit shift by zero. The [Memory] width is
//! the size in bits of one memory element, including on sign-extending
//! loads. Prefetch has width zero and no architectural data transfer.
//! The base and index still contribute to [effects].
//!
//! Addressing follows Arm AARCHMRS 2026-03, A64 ldst classes loadlit,
//! ldstpair, ldstnapair, ldst_pos, ldst_unscaled, ldst_unpriv, ldst_immpre,
//! ldst_immpost and ldst_regoff. Constrained-unpredictable register overlap
//! retains its instruction shape and raw span. The assembler rejects it.

use super::*;
use a64::gp;
mod special;

/// Data operation for a single transfer. The number denotes the destination
/// or source register width. The addressing mode selects the spelling
/// (for example LDRSB, LDURSB or LDTRSB).
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Single {
    Strb = 0,
    Ldrb = 1,
    Ldrsb64 = 2,
    Ldrsb32 = 3,
    Strh = 4,
    Ldrh = 5,
    Ldrsh64 = 6,
    Ldrsh32 = 7,
    Str32 = 8,
    Ldr32 = 9,
    Ldrsw = 10,
    Str64 = 12,
    Ldr64 = 13,
    Prfm = 14,
}

/// Extension applied to an index before the optional left shift.
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Extend {
    Uxtw = 2,
    Lsl = 3,
    Sxtw = 6,
    Sxtx = 7,
}

/// Immediate displacements in [Memory] are always expressed in bytes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Address {
    Unsigned,
    Unscaled,
    PreIndex,
    PostIndex,
    Unprivileged,
    /// Set `shifted` for the element-size shift (three for PRFM).
    Register {
        extend: Extend,
        shifted: bool,
    },
}

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Pair {
    Stp32 = 0,
    Ldp32 = 1,
    Ldpsw = 3,
    Stp64 = 4,
    Ldp64 = 5,
}

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PairAddress {
    NonTemporal,
    PostIndex,
    Offset,
    PreIndex,
}

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Literal {
    Ldr32,
    Ldr64,
    Ldrsw,
    Prfm,
}

/// Form selector shared by decoding, typed assembly and checked edits.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Op(u32);

/// Enumerate single, paired and literal transfers. The operand widths and
/// index classes for each form can be inspected with [Op::example].
pub fn forms() -> impl Iterator<Item = Op> {
    use self::Extend::*;
    use Address::*;
    use Single::*;
    let singles = [
        Strb, Ldrb, Ldrsb64, Ldrsb32, Strh, Ldrh, Ldrsh64, Ldrsh32, Str32, Ldr32, Ldrsw, Str64,
        Ldr64, Prfm,
    ];
    let pairs = [
        Pair::Stp32,
        Pair::Ldp32,
        Pair::Ldpsw,
        Pair::Stp64,
        Pair::Ldp64,
    ];
    let literals = [
        Literal::Ldr32,
        Literal::Ldr64,
        Literal::Ldrsw,
        Literal::Prfm,
    ];
    singles
        .into_iter()
        .flat_map(|kind| {
            let immediate = [Unsigned, Unscaled, PreIndex, PostIndex, Unprivileged];
            let indexed = [Uxtw, Lsl, Sxtw, Sxtx].into_iter().flat_map(|extend| {
                [false, true]
                    .into_iter()
                    .map(move |shifted| Register { extend, shifted })
            });
            immediate
                .into_iter()
                .chain(indexed)
                .filter_map(move |a| Op::single(kind, a).ok())
        })
        .chain(pairs.into_iter().flat_map(|kind| {
            use PairAddress as A;
            [A::NonTemporal, A::PostIndex, A::Offset, A::PreIndex]
                .into_iter()
                .filter_map(move |a| Op::pair(kind, a).ok())
        }))
        .chain(literals.into_iter().map(Op::literal))
        .chain([
            Op::RPRFM,
            Op::LD64B,
            Op::ST64B,
            Op::ST64BV,
            Op::ST64BV0,
            Op::GCSSTR,
            Op::GCSSTTR,
        ])
}

impl Op {
    /// Range prefetch. The operands are an imm6 hint, an X register
    /// describing the range and a base-only, width-zero memory operand.
    /// The encoding remains legal as a no-op without [ext::RPRFM].
    pub const RPRFM: Self = Self(0xf8a0_4818);

    /// Validate fixed bits, including the extension selector and byte shift.
    pub fn from_code(code: u32) -> Option<Self> {
        if !matches(code) {
            return None;
        }
        let op = Self(code);
        (op.example().ok()?.code == code).then_some(op)
    }

    /// An editable example at IP zero with the required extensions. Separate
    /// transfer registers and SP avoid register overlap on writeback.
    pub fn example(self) -> Result<Instruction<'static>> {
        let fields = if self.0 & 0x3e00_0000 == 0x2800_0000 {
            1 << 10 | 31 << 5
        } else if self.0 & 0x3f00_0000 == 0x1800_0000 {
            0
        } else {
            31 << 5
        };
        let mut i = Instruction::new(A64.with_extensions(self.extension()), 0, &[], 0, "");
        decode(&mut i, self.0 | fields)?;
        i.advance = 4;
        Ok(i)
    }

    pub fn single(kind: Single, address: Address) -> Result<Self> {
        use Address::*;
        let fixed = match address {
            Unsigned => 0x3900_0000,
            Unscaled => 0x3800_0000,
            Register { extend, shifted } => {
                0x3820_0800 | (extend as u32) << 13 | u32::from(shifted) << 12
            }
            _ if kind == Single::Prfm => return Err(Error::Operand),
            PostIndex => 0x3800_0400,
            Unprivileged => 0x3800_0800,
            PreIndex => 0x3800_0c00,
        };
        let k = kind as u32;
        Ok(Self(fixed | (k >> 2) << 30 | (k & 3) << 22))
    }

    pub fn pair(kind: Pair, address: PairAddress) -> Result<Self> {
        if kind == Pair::Ldpsw && address == PairAddress::NonTemporal {
            return Err(Error::Operand);
        }
        let k = kind as u32;
        Ok(Self(
            0x2800_0000 | (k >> 1) << 30 | (k & 1) << 22 | (address as u32) << 23,
        ))
    }

    pub const fn literal(kind: Literal) -> Self {
        Self(0x1800_0000 | (kind as u32) << 30)
    }

    pub const fn code(self) -> u32 {
        self.0
    }

    /// Retain the exact selected address mode of a decoded instruction.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        if i.profile.target != Target::Arm || i.profile.mode != 64 {
            return None;
        }
        Self::from_code(i.code)
    }

    /// Assemble register(s) followed by a memory operand. PRFM and PRFUM
    /// take an immediate hint in the first slot. Literal memory uses [PC]
    /// and an absolute target. Indexed memory includes an explicit scale.
    #[cfg(feature = "asm")]
    pub fn assemble(
        self,
        p: Profile,
        ip: u64,
        operands: &[Operand<'_>],
    ) -> Result<Instruction<'static>> {
        validate(p, ip)?;
        if p.mode != 64 {
            return Err(Error::Profile);
        }
        if operands.len() > 3 || operands.contains(&Operand::None) {
            return Err(Error::Operand);
        }
        let mut request = Instruction::new(p, ip, &[], self.0, "");
        request.operands[..operands.len()].copy_from_slice(operands);
        let word = encode(&request, ip)?;
        let mut i = Instruction::new(p, ip, &[], 0, "");
        decode(&mut i, word)?;
        if i.code != self.0 || i.operands != request.operands {
            return Err(Error::Operand);
        }
        i.advance = 4;
        Ok(i)
    }
}

/// The masks leave the adjacent SIMD, pointer-authenticated and atomic
/// encoding spaces to their respective decoders.
pub(super) fn special(w: u32) -> bool {
    special::parse(w).is_some()
}

pub(super) fn matches(w: u32) -> bool {
    special(w)
        || matches!(w & 0x3f00_0000, 0x1800_0000 | 0x3900_0000)
        || w & 0x3e00_0000 == 0x2800_0000
        || w & 0x3f20_0000 == 0x3800_0000
        || w & 0x3f20_0c00 == 0x3820_0800
}

fn writeback(i: &mut Instruction<'_>, mode: u32) {
    if mode & 1 != 0 {
        i.modifiers |= WRITEBACK;
        if mode == 1 {
            i.modifiers |= POST_INDEX;
        }
    }
}

// A writeback base cannot double as the data register. Register 31
// denotes SP for the base and ZR for the transfer. Duplicate pair load
// destinations are constrained even without writeback.
fn overlap(w: u32) -> bool {
    let n = w >> 5 & 31;
    let t = w & 31;
    if w & 0x3e00_0000 == 0x2800_0000 {
        let t2 = w >> 10 & 31;
        w & (1 << 22) != 0 && t == t2 || w & (1 << 23) != 0 && n != 31 && (n == t || n == t2)
    } else {
        w & 0x3f20_0400 == 0x3800_0400 && n != 31 && n == t
    }
}

fn pair(i: &mut Instruction<'_>, w: u32, base: u16) -> Result<()> {
    let mode = w >> 23 & 3;
    let load = w & (1 << 22) != 0;
    let opc = w >> 30;
    let name = match (opc, mode, load) {
        (1, 0, _) => return Err(Error::Invalid),
        (1, _, true) => "ldpsw",
        // Optional STGP and unprivileged pair extensions.
        (1 | 3, _, _) => return Err(Error::Unsupported),
        (_, 0, false) => "stnp",
        (_, 0, true) => "ldnp",
        (_, _, false) => "stp",
        (_, _, true) => "ldp",
    };
    let t = w & 31;
    let t2 = w >> 10 & 31;
    i.available = !overlap(w);
    writeback(i, mode);
    // LDPSW has two X destinations and the same scaling as LDP Wt, Wt2.
    let scale = if opc == 2 { 3 } else { 2 };
    let m = memory(base, sign(w >> 15, 7) << scale, 8 << scale);
    set(
        i,
        w & 0xffc0_0000,
        name,
        &[
            Reg(gp(t, opc != 0, false)),
            Reg(gp(t2, opc != 0, false)),
            Mem(m),
        ],
        if load { 4 } else { 3 },
        if load { 3 } else { 4 },
    );
    Ok(())
}

pub(super) fn decode(i: &mut Instruction<'_>, w: u32) -> Result<()> {
    if let Some(op) = special::parse(w) {
        return op.special_decode(i, w);
    }
    let t = w & 31;
    let base = gp(w >> 5 & 31, true, true);
    let size = w >> 30;
    if w & 0x3e00_0000 == 0x2800_0000 {
        return pair(i, w, base);
    }
    if w & 0x3f00_0000 == 0x1800_0000 {
        let hint = size == 3;
        let mut m = memory(PC, 0, [32, 64, 32, 0][size as usize]);
        m.target = Some(i.ip.wrapping_add_signed(sign(w >> 5, 19) * 4));
        let rt = if hint {
            Imm(t.into())
        } else {
            Reg(gp(t, size != 0, false))
        };
        set(
            i,
            w & 0xff00_0000,
            ["ldr", "ldr", "ldrsw", "prfm"][size as usize],
            &[rt, Mem(m)],
            if hint { 0 } else { 2 },
            u8::from(!hint),
        );
        return Ok(());
    }

    let opc = w >> 22 & 3;
    let key = (size << 2 | opc) as usize;
    let indexed = w & 0x3f20_0c00 == 0x3820_0800;
    let scaled = w & (1 << 24) != 0;
    let mode = if indexed || scaled { 0 } else { w >> 10 & 3 };
    // Columns select ordinary, unscaled and unprivileged spellings.
    const NAMES: [[&str; 3]; 16] = [
        ["strb", "sturb", "sttrb"],
        ["ldrb", "ldurb", "ldtrb"],
        ["ldrsb", "ldursb", "ldtrsb"],
        ["ldrsb", "ldursb", "ldtrsb"],
        ["strh", "sturh", "sttrh"],
        ["ldrh", "ldurh", "ldtrh"],
        ["ldrsh", "ldursh", "ldtrsh"],
        ["ldrsh", "ldursh", "ldtrsh"],
        ["str", "stur", "sttr"],
        ["ldr", "ldur", "ldtr"],
        ["ldrsw", "ldursw", "ldtrsw"],
        ["", "", ""],
        ["str", "stur", "sttr"],
        ["ldr", "ldur", "ldtr"],
        ["prfm", "prfum", ""],
        ["", "", ""],
    ];
    let column = if mode == 2 {
        2
    } else {
        usize::from(!indexed && !scaled && mode == 0)
    };
    let name = NAMES[key][column];
    let hint = key == Single::Prfm as usize;
    if name.is_empty() || hint && mode != 0 {
        return Err(Error::Invalid);
    }
    i.available = !overlap(w);
    let mut m = memory(base, 0, if hint { 0 } else { 8 << size });
    let code = if indexed {
        if w & (1 << 14) == 0 {
            return Err(Error::Invalid);
        }
        // Rt<4:3> == 11 selects optional RPRFM, where Rm is a descriptor.
        if hint && t >= 24 {
            let operation = (w >> 10 & 32) | (w >> 9 & 24) | (t & 7);
            let meta = Reg(gp(w >> 16 & 31, true, false));
            let reads = if i.profile.extensions & ext::RPRFM != 0 {
                2
            } else {
                0
            };
            set(
                i,
                Op::RPRFM.code(),
                "rprfm",
                &[Imm(operation.into()), meta, Mem(m)],
                reads,
                0,
            );
            return Ok(());
        }
        i.modifiers |= INDEXED;
        m.index = gp(w >> 16 & 31, w & (1 << 13) != 0, false);
        m.scale = if w & (1 << 12) != 0 { 1 << size } else { 1 };
        w & 0xffe0_fc00
    } else if scaled {
        m.displacement = ((w >> 10 & 4095) << size).into();
        w & 0xffc0_0000
    } else {
        writeback(i, mode);
        if mode == 2 {
            i.modifiers |= UNPRIVILEGED;
        }
        m.displacement = sign(w >> 12, 9);
        w & 0xffe0_0c00
    };
    let rt = if hint {
        Imm(t.into())
    } else {
        Reg(gp(t, size == 3 || opc == 2, false))
    };
    let (reads, writes) = if hint {
        (0, 0)
    } else if opc == 0 {
        (1, 2)
    } else {
        (2, 1)
    };
    set(i, code, name, &[rt, Mem(m)], reads, writes);
    Ok(())
}

#[cfg(feature = "encode")]
pub(super) fn encode(i: &Instruction<'_>, ip: u64) -> Result<u32> {
    let op = i.code;
    let [a, b, c, ..] = i.operands;
    if let Some(form) = special::parse(op) {
        return form.special_encode(i);
    }
    if op == Op::RPRFM.code() {
        let Mem(m) = c else {
            return Err(Error::Operand);
        };
        let operation = imm(a)?;
        if operation > 63 {
            return Err(Error::Range);
        }
        return Ok(op
            | r(b)? << 16
            | r(Reg(m.base))? << 5
            | (operation & 32) << 10
            | (operation & 24) << 9
            | (operation & 7));
    }
    let hint =
        matches!(op, 0xd800_0000 | 0xf980_0000 | 0xf880_0000) || op & 0xffe0_0c00 == 0xf8a0_0800;
    let t = if hint {
        let value = imm(a)?;
        if value > 31 || value >= 24 && op & 0xffe0_0c00 == 0xf8a0_0800 {
            return Err(Error::Range);
        }
        value
    } else {
        r(a)?
    };
    if op & 0x3e00_0000 == 0x2800_0000 {
        let Mem(m) = c else {
            return Err(Error::Operand);
        };
        let scale = if op >> 30 == 2 { 3 } else { 2 };
        let word =
            op | t | r(b)? << 10 | r(Reg(m.base))? << 5 | offset(m.displacement, scale, 7)? << 15;
        if overlap(word) {
            return Err(Error::Invalid);
        }
        return Ok(word);
    }
    let Mem(m) = b else {
        return Err(Error::Operand);
    };
    if op & 0x3f00_0000 == 0x1800_0000 {
        let target = m.target.ok_or(Error::Operand)?;
        return Ok(op | t | offset(target.wrapping_sub(ip) as i64, 2, 19)? << 5);
    }
    let bits = if op & 0x3f20_0c00 == 0x3820_0800 {
        r(Reg(m.index))? << 16
    } else if op & (1 << 24) != 0 {
        let size = op >> 30;
        if !(0..=4095 << size).contains(&m.displacement) {
            return Err(Error::Range);
        }
        if m.displacement & ((1 << size) - 1) != 0 {
            return Err(Error::Alignment);
        }
        ((m.displacement as u32) >> size) << 10
    } else {
        offset(m.displacement, 0, 9)? << 12
    };
    let word = op | t | r(Reg(m.base))? << 5 | bits;
    if overlap(word) {
        return Err(Error::Invalid);
    }
    Ok(word)
}

/// Physical register masks. Bit 31 represents SP. Register reads of zero
/// and discarded writes to zero make no contribution. Memory sizes here
/// cover both elements of a pair.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Effects {
    pub gpr_read: u32,
    pub gpr_written: u32,
    pub read_bytes: u8,
    pub written_bytes: u8,
    pub prefetch: bool,
    /// Base transfer has writeback overlap or duplicate load destinations.
    /// Returned masks describe nominal accesses only in this case.
    pub constrained: bool,
}

/// Inspect the effects of a decoded or assembled A64 integer transfer,
/// including LDRAA and LDRAB from the pointer-authentication catalog.
pub fn effects(i: &Instruction<'_>) -> Option<Effects> {
    if Op::of(i).is_none() && !pauth::Form::of(i).is_some_and(|f| f.is_load()) {
        return None;
    }
    if i.code == Op::RPRFM.code() && i.profile.extensions & ext::RPRFM == 0 {
        return Some(Effects::default());
    }
    let bit = |id| match id {
        0..=30 | 32..=62 => 1u32 << (id & 31),
        SP => 1 << 31,
        _ => 0,
    };
    let mut e = Effects {
        constrained: !i.available && !special(i.code) && matches(i.code),
        ..Default::default()
    };
    let op = Op(i.code);
    for (slot, &arg) in i.operands().iter().enumerate() {
        let read = i.effects.reads & (1 << slot) != 0;
        let write = i.effects.writes & (1 << slot) != 0;
        match arg {
            Reg(r) => {
                let mask = if op.ls64() && slot == usize::from(op.status()) {
                    if !(32..=54).contains(&r) || r & 1 != 0 {
                        return None;
                    }
                    255u32 << (r - 32)
                } else {
                    bit(r)
                };
                if read {
                    e.gpr_read |= mask;
                }
                if write {
                    e.gpr_written |= mask;
                }
            }
            Mem(m) => {
                e.gpr_read |= bit(m.base);
                if i.modifiers & INDEXED != 0 {
                    e.gpr_read |= bit(m.index);
                }
                if i.modifiers & WRITEBACK != 0 {
                    e.gpr_written |= bit(m.base);
                }
                let bytes =
                    u8::try_from(m.width / if slot == 2 && !op.status() { 4 } else { 8 }).ok()?;
                if read {
                    e.read_bytes = bytes;
                }
                if write {
                    e.written_bytes = bytes;
                }
                e.prefetch = !read && !write;
            }
            _ => {}
        }
    }
    Some(e)
}
