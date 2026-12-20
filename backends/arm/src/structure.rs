//! AArch32 Advanced SIMD structure loads and stores.
//!
//! The operand sequence is the first D register, the number of D registers,
//! the memory operand and, for [Kind::Lane], the lane index. Memory width
//! counts all transferred bits. A post-index displacement is the update
//! after the access. The address itself is always the old base.
//! [info] distinguishes interleaving, stride, alignment and replication.
//! [crate::simd::effects] resolves D-register and address-register masks.
use super::*;
#[cfg(feature = "format")]
mod print;
mod selector;
#[cfg(feature = "format")]
pub(crate) use print::render;
pub use selector::Op;

/// Interpretation of the register list.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Kind {
    /// Transfer all 64 bits of every D register in the list.
    Multiple = 0,
    /// Load or store one element in each register.
    Lane = 1,
    /// Load a structure and duplicate each field to all its lanes.
    Replicate = 2,
}

/// The value encoded in Rm selects the addressing mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Update {
    /// No base-register update.
    None = 0,
    /// Add the transfer size in bytes.
    Immediate = 1,
    /// Add the contents of the post-index register.
    Register = 2,
}
impl Update {
    fn from_rm(rm: u32) -> Self {
        match rm {
            15 => Self::None,
            13 => Self::Immediate,
            _ => Self::Register,
        }
    }
    fn rm(self) -> u32 {
        match self {
            Self::None => 15,
            Self::Immediate => 13,
            Self::Register => 0,
        }
    }
    fn flags(self) -> u64 {
        match self {
            Self::None => 0,
            Self::Immediate => WRITEBACK | POST_INDEX,
            Self::Register => WRITEBACK | POST_INDEX | INDEXED,
        }
    }
}

/// A decoded VLD1–VLD4 or VST1–VST4 operation. Bit n of
/// `register_mask` represents Dn.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Info {
    /// Structure load/store kind.
    pub kind: Kind,
    /// Post-index base update mode.
    pub update: Update,
    /// Whether the transfer loads from memory.
    pub load: bool,
    /// Elements per structure. This is the digit in the mnemonic.
    pub fields: u8,
    /// Element width in bits.
    pub element_bits: u8,
    /// Physical D registers, possibly more than the number of fields.
    pub registers: u8,
    /// Distance between consecutive printed D names, one or two.
    pub stride: u8,
    /// Explicit alignment in bits. Zero means no alignment annotation.
    pub alignment_bits: u16,
    /// Total memory traffic for the entire instruction, in bytes.
    pub transfer_bytes: u8,
    /// Bitmask of D registers accessed.
    pub register_mask: u32,
}

impl Info {
    fn mnemonic(self) -> &'static str {
        let names = if self.load {
            ["vld1", "vld2", "vld3", "vld4"]
        } else {
            ["vst1", "vst2", "vst3", "vst4"]
        };
        names[usize::from(self.fields - 1)]
    }
    fn mask(self, first: u32) -> Result<u32> {
        let mut mask = 0;
        for r in 0..self.registers {
            let d = first + u32::from(r * self.stride);
            if d >= 32 {
                return Err(Error::Range);
            }
            mask |= 1 << d;
        }
        Ok(mask)
    }
    fn memory(self, base: u16, index: Option<u16>) -> Result<Memory> {
        if base >= 15 {
            return Err(Error::Operand);
        }
        let mut mem = memory(base, 0, u16::from(self.transfer_bytes) * 8);
        match (self.update, index) {
            (Update::None, None) => {}
            (Update::Immediate, None) => mem.displacement = i64::from(self.transfer_bytes),
            (Update::Register, Some(r @ (0..=12 | 14))) => {
                mem.index = r;
                mem.scale = 1;
            }
            _ => return Err(Error::Operand),
        }
        Ok(mem)
    }
    fn lane_shift(self) -> u32 {
        self.element_bits.ilog2() + 2
    }
    fn lane_mask(self) -> u32 {
        if self.kind == Kind::Lane {
            (u32::from(64 / self.element_bits) - 1) << self.lane_shift()
        } else {
            0
        }
    }
}

pub(super) fn matches(p: Profile, w: u32) -> bool {
    p.target == Target::Arm
        && p.options & M_PROFILE == 0
        && matches!(
            (p.mode, w & 0xff10_0000),
            (32, 0xf400_0000) | (16, 0xf900_0000)
        )
}
fn enabled(p: Profile) -> bool {
    p.options & (NO_FP | NO_ASIMD | M_PROFILE) == 0 && p.extensions_1 & R_SP_ONLY == 0
}

pub(super) fn decode(i: &mut Instruction<'_>, w: u32) -> Result<()> {
    let op = selector::split(w).ok_or(Error::Invalid)?;
    let meta = op.describe();
    let base = (w >> 16 & 15) as u16;
    let first = (w >> 12 & 15) | (w >> 18 & 16);
    meta.mask(first).map_err(|_| Error::Invalid)?;
    let idx = (meta.update == Update::Register).then_some((w & 15) as u16);
    let mem = meta.memory(base, idx).map_err(|_| Error::Invalid)?;
    let lane = if meta.kind == Kind::Lane {
        Imm(u64::from((w & meta.lane_mask()) >> meta.lane_shift()))
    } else {
        Operand::None
    };
    i.modifiers |= meta.update.flags();
    i.available = enabled(i.profile);
    set(
        i,
        op.code(i.profile),
        meta.mnemonic(),
        &[
            FpView::D.op(first),
            Imm(meta.registers.into()),
            Mem(mem),
            lane,
        ],
        if meta.load {
            4 | u8::from(meta.kind == Kind::Lane)
        } else {
            1
        },
        if meta.load { 1 } else { 4 },
    );
    Ok(())
}

// The query and encoder use the same list, address and lane validation.
// Only the encoder requires the optional vector bank to be enabled.
fn checked(op: Op, ops: &[Operand<'_>; 5]) -> Result<(Info, u32)> {
    let mut meta = op.describe();
    let [
        Reg(d @ 288..=319),
        Imm(count),
        Mem(mem),
        lane,
        Operand::None,
    ] = *ops
    else {
        return Err(Error::Operand);
    };
    if count != u64::from(meta.registers) {
        return Err(Error::Operand);
    }
    let first = u32::from(d - 288);
    meta.register_mask = meta.mask(first)?;
    let index = (meta.update == Update::Register).then_some(mem.index);
    if mem != meta.memory(mem.base, index)? {
        return Err(Error::Operand);
    }
    let mut fields = (first & 15) << 12 | (first & 16) << 18 | u32::from(mem.base) << 16;
    if let Some(r) = index {
        fields |= u32::from(r)
    }
    match (meta.kind, lane) {
        (Kind::Lane, Imm(n)) => {
            if n >= u64::from(64 / meta.element_bits) {
                return Err(Error::Range);
            }
            fields |= (n as u32) << meta.lane_shift();
        }
        (Kind::Multiple | Kind::Replicate, Operand::None) => {}
        _ => return Err(Error::Operand),
    }
    Ok((meta, fields))
}

/// Return transfer metadata for valid operands, even when the profile
/// disables the vector bank. Reject inconsistent list or address edits.
pub fn info(i: &Instruction<'_>) -> Option<Info> {
    let op = Op::of(i)?;
    let (meta, _) = checked(op, &i.operands).ok()?;
    (i.modifiers & (WRITEBACK | POST_INDEX | INDEXED) == meta.update.flags()).then_some(meta)
}

pub(super) fn effects(i: &Instruction<'_>) -> Option<simd::Effects> {
    let meta = info(i)?;
    let Mem(m) = i.operands[2] else { return None };
    let base = 1u32 << m.base;
    let mut e = simd::Effects {
        gpr_read: base,
        ..Default::default()
    };
    if meta.update != Update::None {
        e.gpr_written = base
    }
    if meta.update == Update::Register {
        e.gpr_read |= 1 << m.index
    }
    if meta.load {
        e.vector_written = meta.register_mask
    }
    if !meta.load || meta.kind == Kind::Lane {
        e.vector_read = meta.register_mask
    }
    Some(e)
}

#[cfg(feature = "encode")]
pub(super) fn encode(i: &Instruction<'_>) -> Result<u32> {
    if !enabled(i.profile) {
        return Err(Error::Profile);
    }
    let op = Op::of(i).ok_or(Error::Operand)?;
    let (_, fields) = checked(op, &i.operands)?;
    Ok(i.code | fields)
}

/// Construct an A32 or unpredicated T32 transfer. Use [Op::memory] to
/// select the right width and writeback. The first register is a D view.
#[cfg(feature = "asm")]
pub fn assemble(p: Profile, ip: u64, op: Op, ops: &[Operand<'_>]) -> Result<Instruction<'static>> {
    build(p, ip, State::default(), op, ops)
}

/// Construct a T32 transfer with its exact incoming IT state.
#[cfg(feature = "asm")]
pub fn assemble_thumb(
    p: Profile,
    ip: u64,
    state: State,
    op: Op,
    ops: &[Operand<'_>],
) -> Result<Instruction<'static>> {
    if p.mode != 16 {
        return Err(Error::Profile);
    }
    build(p, ip, state, op, ops)
}
#[cfg(feature = "asm")]
fn build(
    p: Profile,
    ip: u64,
    state: State,
    op: Op,
    operands: &[Operand<'_>],
) -> Result<Instruction<'static>> {
    validate(p, ip)?;
    if !matches!(p.mode, 16 | 32) || !enabled(p) {
        return Err(Error::Profile);
    }
    if !(3..=4).contains(&operands.len()) || operands.contains(&Operand::None) {
        return Err(Error::Operand);
    }
    let mut ops = [Operand::None; 5];
    ops[..operands.len()].copy_from_slice(operands);
    let (_, fields) = checked(op, &ops)?;
    let code = op.code(p);
    let mut i = Instruction::new(p, ip, &[], 0, "");
    if p.mode == 16 {
        arm32::thumb(&mut i, code | fields, state)?;
    } else {
        arm32::arm(&mut i, code | fields)?;
    }
    if i.code != code || i.operands != ops {
        return Err(Error::Operand);
    }
    i.advance = 4;
    Ok(i)
}
