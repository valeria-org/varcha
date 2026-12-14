//! A64 scalar FP and Advanced SIMD operands, construction and backing
//! register masks. AArch32 Advanced SIMD and VFP masks use the D register bank.
use super::*;
pub mod mixed;

/// Bit n names Vn on A64, Dn on A32 or Thumb. Both D registers of an
/// AArch32 Q operand are included. GPR masks use bit 31 for A64 SP,
/// and omit reads and writes to the zero registers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Effects {
    pub vector_read: u32,
    pub vector_written: u32,
    pub gpr_read: u32,
    pub gpr_written: u32,
}
fn list_position(i: &Instruction<'_>) -> Option<(usize, usize)> {
    if i.profile.mode != 64 {
        return neon::table(i).then_some((1, 2));
    }
    if i.code & 0xbe00_0000 == 0x0c00_0000 {
        Some((0, 1))
    } else if i.code & 0xbfe0_8c00 == 0x0e00_0000 || mixed::lookup(i.code) {
        Some((1, 2))
    } else {
        None
    }
}

fn index(id: u16) -> Option<u32> {
    match id {
        SP | WSP => Some(31),
        0..=30 | 32..=62 => Some(u32::from(id & 31)),
        _ => None,
    }
}

/// Resolve read and write masks, including wrapping vector lists, address
/// registers and writeback. Lane-level partial writes mark the register as
/// both read and written. Returns None for unrelated instructions.
pub fn effects(i: &Instruction<'_>) -> Option<Effects> {
    if let Some(e) = mstate::effects(i) {
        return Some(e);
    }
    if let Some(info) = cde::info(i) {
        return info.vector_effects();
    }
    if structure::matches(i.profile, i.code) {
        return structure::effects(i);
    }
    if i.profile.mode != 64
        && let Some(e) = vfp::effects(i)
    {
        return Some(e);
    }
    // A scalar SVE reduction also accesses scalable and predicate registers.
    // Return its complete effects from sve::info instead.
    if i.modifiers & SCALABLE != 0 {
        return None;
    }
    if i.profile.target != Target::Arm
        || (i.profile.mode != 64 && crypto::operation(i).is_none() && neon::Op::of(i).is_none())
    {
        return None;
    }
    let mut e = Effects::default();
    let mut found = false;
    for (n, &arg) in i.operands().iter().enumerate() {
        let read = i.effects.reads & 1 << n != 0;
        let write = i.effects.writes & 1 << n != 0;
        match arg {
            Reg(r) if r >= 160 => {
                let mask = if i.profile.mode != 64 && (160..=175).contains(&r) {
                    3 << ((r - 160) * 2)
                } else {
                    let (view, mut k) = fp_register(r)?;
                    if i.profile.mode != 64 && view == FpView::S {
                        k /= 2;
                    }
                    let mut count = 1;
                    if let Some((first, num)) = list_position(i)
                        && first == n
                    {
                        let Imm(c @ 1..=4) = i.operands[num] else {
                            return None;
                        };
                        count = c;
                    }
                    ((1u32 << count) - 1).rotate_left(k.into())
                };
                found = true;
                if read {
                    e.vector_read |= mask
                }
                if write {
                    e.vector_written |= mask
                }
            }
            Reg(r) => {
                if let Some(k) = index(r) {
                    if read {
                        e.gpr_read |= 1 << k
                    }
                    if write {
                        e.gpr_written |= 1 << k
                    }
                }
            }
            Mem(m) => {
                if let Some(k) = index(m.base) {
                    e.gpr_read |= 1 << k;
                    if i.modifiers & WRITEBACK != 0 {
                        e.gpr_written |= 1 << k
                    }
                }
                if i.modifiers & INDEXED != 0
                    && let Some(k) = index(m.index)
                {
                    e.gpr_read |= 1 << k
                }
            }
            _ => {}
        }
    }
    found.then_some(e)
}

/// A checked FP register operand.
pub fn reg(view: FpView, n: u8) -> Result<Operand<'static>> {
    Ok(Reg(view.reg(n)?))
}

/// A selected A64 operation. Each arrangement has a separate form code.
/// Use [Op::of] with a decoded operation to preserve predicate and copy bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Op {
    code: u32,
    bits: u64,
}

impl Op {
    /// Create a candidate form from the fixed bits. Assembly verifies the
    /// code, feature gates, arrangement and operand shape together.
    pub const fn from_code(code: u32) -> Self {
        Self { code, bits: 0 }
    }
    pub const fn code(self) -> u32 {
        self.code
    }
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        if i.profile.mode != 64 {
            return None;
        }
        effects(i)?;
        Some(Self {
            code: i.code,
            bits: i.modifiers & (PRED | 15 | COPY_UNUSED),
        })
    }
}
pub const SDOT4S: Op = Op::from_code(0x4e80_9400);
pub const UDOT4S: Op = Op::from_code(0x6e80_9400);
pub const BFDOT4S: Op = Op::from_code(0x6e40_fc00);
pub const BFMMLA: Op = Op::from_code(0x6e40_ec00);
pub const SMMLA: Op = Op::from_code(0x4e80_a400);
pub const FMLA_ELEMENT4S: Op = Op::from_code(0x4f80_1000);
pub const FCMLA_ELEMENT4S: Op = Op::from_code(0x6f80_1000);
pub const SQDMLAL_H: Op = Op::from_code(0x5e60_9000);
pub const TBL16B: Op = Op::from_code(0x4e00_0000);
pub const TBX16B: Op = Op::from_code(0x4e00_1000);
pub const LD1_16B: Op = Op::from_code(0x4c40_7000);
pub const ST1_16B: Op = Op::from_code(0x4c00_7000);

/// Build a checked A64 scalar FP, Advanced SIMD or FP register transfer.
/// Lists are a first register and an immediate count. By-element operations
/// append the lane number and, for FCMLA, a rotation in degrees.
#[cfg(feature = "asm")]
pub fn assemble(
    p: Profile,
    ip: u64,
    op: Op,
    operands: &[Operand<'_>],
) -> Result<Instruction<'static>> {
    validate(p, ip)?;
    if p.mode != 64 {
        return Err(Error::Profile);
    }
    if operands.len() > 5 || operands.contains(&Operand::None) {
        return Err(Error::Operand);
    }
    if let Some(form) = lsui::Form::from_code(op.code)
        && form.vector()
    {
        return form.assemble(p, ip, operands);
    }
    let mut request = Instruction::new(p, ip, &[], op.code, "");
    request.operands[..operands.len()].copy_from_slice(operands);
    request.modifiers = op.bits;
    if matches!(request.operands[2], Mem(Memory { scale: 1, .. })) {
        request.modifiers |= INDEXED
    }
    let w = a64::encode(&request, ip)?;
    let mut i = Instruction::new(p, ip, &[], 0, "");
    a64::decode(&mut i, w)?;
    if i.code != op.code || i.operands != request.operands || effects(&i).is_none() {
        return Err(Error::Operand);
    }
    i.advance = 4;
    Ok(i)
}
