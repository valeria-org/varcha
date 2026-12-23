//! Wide Thumb integer immediates. Registers use the AArch32 numbers 0..=14.
//! ADR takes an absolute 32-bit target. Other constants are expanded unsigned
//! integers. ADDW and SUBW select the plain twelve-bit immediate.
use super::*;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u32)]
/// Wide Thumb immediate data-processing form key.
pub enum Op {
    /// Wide Thumb `and` immediate form.
    And = 0xf000_0000,
    /// Wide Thumb `ands` immediate form.
    Ands = 0xf010_0000,
    /// Wide Thumb `tst` immediate form.
    Tst = 0xf010_0f00,
    /// Wide Thumb `bic` immediate form.
    Bic = 0xf020_0000,
    /// Wide Thumb `bics` immediate form.
    Bics = 0xf030_0000,
    /// Wide Thumb `orr` immediate form.
    Orr = 0xf040_0000,
    /// Wide Thumb `orrs` immediate form.
    Orrs = 0xf050_0000,
    /// Wide Thumb `mov` immediate form.
    Mov = 0xf04f_0000,
    /// Wide Thumb `movs` immediate form.
    Movs = 0xf05f_0000,
    /// Wide Thumb `orn` immediate form.
    Orn = 0xf060_0000,
    /// Wide Thumb `orns` immediate form.
    Orns = 0xf070_0000,
    /// Wide Thumb `mvn` immediate form.
    Mvn = 0xf06f_0000,
    /// Wide Thumb `mvns` immediate form.
    Mvns = 0xf07f_0000,
    /// Wide Thumb `eor` immediate form.
    Eor = 0xf080_0000,
    /// Wide Thumb `eors` immediate form.
    Eors = 0xf090_0000,
    /// Wide Thumb `teq` immediate form.
    Teq = 0xf090_0f00,
    /// Wide Thumb `add` immediate form.
    Add = 0xf100_0000,
    /// Wide Thumb `adds` immediate form.
    Adds = 0xf110_0000,
    /// Wide Thumb `cmn` immediate form.
    Cmn = 0xf110_0f00,
    /// Wide Thumb `adc` immediate form.
    Adc = 0xf140_0000,
    /// Wide Thumb `adcs` immediate form.
    Adcs = 0xf150_0000,
    /// Wide Thumb `sbc` immediate form.
    Sbc = 0xf160_0000,
    /// Wide Thumb `sbcs` immediate form.
    Sbcs = 0xf170_0000,
    /// Wide Thumb `sub` immediate form.
    Sub = 0xf1a0_0000,
    /// Wide Thumb `subs` immediate form.
    Subs = 0xf1b0_0000,
    /// Wide Thumb `cmp` immediate form.
    Cmp = 0xf1b0_0f00,
    /// Wide Thumb `rsb` immediate form.
    Rsb = 0xf1c0_0000,
    /// Wide Thumb `rsbs` immediate form.
    Rsbs = 0xf1d0_0000,
    /// Wide Thumb `addw` immediate form.
    Addw = 0xf200_0000,
    /// Wide Thumb `subw` immediate form.
    Subw = 0xf2a0_0000,
    /// Wide Thumb `adr` immediate form.
    Adr = 0xf20f_0000,
    /// Wide Thumb `movw` immediate form.
    Movw = 0xf240_0000,
    /// Wide Thumb `movt` immediate form.
    Movt = 0xf2c0_0000,
}
use Op::*;

/// All supported wide Thumb immediate form keys and mnemonics.
pub const FORMS: [(Op, &str); 33] = [
    (And, "and"),
    (Ands, "ands"),
    (Tst, "tst.w"),
    (Bic, "bic"),
    (Bics, "bics"),
    (Orr, "orr"),
    (Orrs, "orrs"),
    (Mov, "mov.w"),
    (Movs, "movs.w"),
    (Orn, "orn"),
    (Orns, "orns"),
    (Mvn, "mvn"),
    (Mvns, "mvns"),
    (Eor, "eor"),
    (Eors, "eors"),
    (Teq, "teq.w"),
    (Add, "add.w"),
    (Adds, "adds.w"),
    (Cmn, "cmn.w"),
    (Adc, "adc"),
    (Adcs, "adcs"),
    (Sbc, "sbc"),
    (Sbcs, "sbcs"),
    (Sub, "sub.w"),
    (Subs, "subs.w"),
    (Cmp, "cmp.w"),
    (Rsb, "rsb.w"),
    (Rsbs, "rsbs.w"),
    (Addw, "addw"),
    (Subw, "subw"),
    (Adr, "adr.w"),
    (Movw, "movw"),
    (Movt, "movt"),
];

impl Op {
    /// Resolve a canonical form key.
    pub fn from_code(code: u32) -> Option<Self> {
        lookup(code).map(|p| p.0)
    }
    /// Recover the form key of a decoded instruction.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        if i.profile.target != Target::Arm || i.profile.mode != 16 {
            return None;
        }
        Self::from_code(i.code)
    }
    /// Return the canonical form ID.
    pub fn code(self) -> u32 {
        self as u32
    }
    fn test(self) -> bool {
        matches!(self, Tst | Teq | Cmn | Cmp)
    }
    fn unary(self) -> bool {
        matches!(self, Mov | Movs | Mvn | Mvns | Movw | Movt)
    }
}

fn lookup(code: u32) -> Option<(Op, &'static str)> {
    FORMS.into_iter().find(|&(op, _)| op.code() == code)
}

pub(crate) fn matches(w: u32) -> bool {
    w & 0xfa00_8000 == 0xf000_0000
        || matches!(
            w & 0xfbf0_8000,
            0xf200_0000 | 0xf2a0_0000 | 0xf240_0000 | 0xf2c0_0000
        )
}

// T32ExpandImm_C. Replication preserves the input carry. Rotations
// have an implicit leading one and replace C with bit 31.
fn expand(bits: u32) -> u32 {
    let v = bits & 255;
    match bits >> 8 {
        0 => v,
        1 => v * 0x0001_0001,
        2 => v * 0x0100_0100,
        3 => v * 0x0101_0101,
        _ => (128 | (bits & 127)).rotate_right(bits >> 7),
    }
}
#[cfg(feature = "encode")]
fn compress(value: u32) -> Result<u32> {
    if value <= 255 {
        return Ok(value);
    }
    let byte = value & 255;
    if byte * 0x0001_0001 == value {
        return Ok(0x100 | byte);
    }
    if value & 255 == 0 && (value >> 8 & 255) * 0x0100_0100 == value {
        return Ok(0x200 | (value >> 8 & 255));
    }
    if byte * 0x0101_0101 == value {
        return Ok(0x300 | byte);
    }
    // A nonreplicated value has exactly one possible position for its top bit.
    let rotation = value.leading_zeros() + 8;
    let base = value.rotate_left(rotation);
    if base > 255 {
        return Err(Error::Range);
    }
    Ok(rotation << 7 | (base & 127))
}
fn payload(w: u32) -> u32 {
    (w & 255) | (w >> 4 & 0x700) | (w >> 15 & 0x800)
}

pub(super) fn recognize(p: Profile, w: u32) -> Result<u32> {
    let n = w >> 16 & 15;
    let d = w >> 8 & 15;
    let modified = w & 0x0200_0000 == 0;
    let mut code = w & 0xfbf0_8000;
    if modified {
        if d == 15 {
            code |= 0xf00;
        }
        if n == 15 {
            code |= 0xf0000;
        }
    } else if n == 15 && matches!(code, 0xf200_0000 | 0xf2a0_0000) {
        code = Adr.code();
    }
    let (op, _) = lookup(code).ok_or(Error::Invalid)?;
    let bits = payload(w);
    if d == 15 && !op.test() {
        return Err(Error::Invalid);
    }
    if p.options & M_PROFILE != 0 {
        let sp_base = matches!(op, Add | Adds | Addw | Sub | Subs | Subw | Cmp | Cmn) && n == 13;
        if !sp_base && (d == 13 || n == 13 && !op.unary())
            || modified && matches!(bits, 0x100 | 0x200 | 0x300)
        {
            return Err(Error::Invalid);
        }
    }
    Ok(code)
}

pub(crate) fn decode(i: &mut Instruction<'_>, w: u32, pc: u32) -> Result<()> {
    let n = w >> 16 & 15;
    let d = w >> 8 & 15;
    let modified = w & 0x0200_0000 == 0;
    let mut code = w & 0xfbf0_8000;
    if modified {
        if d == 15 {
            code |= 0xf00;
        }
        if n == 15 {
            code |= 0xf0000;
        }
    } else if n == 15 && matches!(code, 0xf200_0000 | 0xf2a0_0000) {
        code = Adr.code();
    }
    let (op, name) = lookup(code).ok_or(Error::Invalid)?;
    let bits = payload(w);
    if d == 15 && !op.test() {
        return Err(Error::Invalid);
    }
    if i.profile.options & M_PROFILE != 0 {
        // Armv8-M Mainline does not inherit Armv8-A's R13 relaxation.
        // On MOVW/T the Rn field is part of the immediate.
        let sp_base = matches!(op, Add | Adds | Addw | Sub | Subs | Subw | Cmp | Cmn) && n == 13;
        if !sp_base && (d == 13 || n == 13 && !op.unary())
            || modified && matches!(bits, 0x100 | 0x200 | 0x300)
        {
            return Err(Error::Invalid);
        }
    }
    if op == Adr {
        let delta = if w & 0x0080_0000 != 0 {
            -i64::from(bits)
        } else {
            i64::from(bits)
        };
        set(i, code, name, &[g(d), To(addr(pc & !3, delta))], 0, 1);
        return Ok(());
    }
    let value = if modified {
        expand(bits)
    } else if op.unary() {
        bits | n << 12
    } else {
        bits
    };
    let rhs = Imm(value.into());
    if op.test() {
        set(i, code, name, &[g(n), rhs], 1, 0);
    } else if op.unary() {
        set(i, code, name, &[g(d), rhs], u8::from(op == Movt), 1);
    } else {
        set(i, code, name, &[g(d), g(n), rhs], 2, 1);
    }
    if matches!(op, Adc | Adcs | Sbc | Sbcs) {
        i.effects.read |= CF;
    }
    if modified && code & 0x0010_0000 != 0 {
        if code & 0x0100_0000 != 0 {
            i.effects.written = NZCV;
        } else {
            i.effects.written = NF | ZF;
            if bits >= 0x400 {
                if value >> 31 != 0 {
                    i.effects.set = CF;
                } else {
                    i.effects.cleared = CF;
                }
            }
        }
    }
    Ok(())
}

#[cfg(any(feature = "encode", feature = "format"))]
pub(super) fn source(i: &Instruction<'_>) -> u32 {
    let &[a, b, c, d] = i.bytes else {
        return 0;
    };
    if i.profile.options & BIG_ENDIAN != 0 {
        u32::from_be_bytes([a, b, c, d])
    } else {
        u32::from_be_bytes([b, a, d, c])
    }
}
#[cfg(feature = "encode")]
pub(crate) fn encode_bits(i: &Instruction<'_>, pc: u32) -> Result<u32> {
    let op = Op::of(i).ok_or(Error::Operand)?;
    let [a, b, c, ..] = i.operands;
    let reg = |arg| match arg {
        Reg(r @ 0..=14) => Ok(u32::from(r)),
        _ => Err(Error::Operand),
    };
    let (mut fields, v) = if op == Adr {
        let off = delta(b, pc & !3)?;
        if off.unsigned_abs() > 4095 {
            return Err(Error::Range);
        }
        let negative = off < 0 || off == 0 && source(i) & 0xfbf0_8000 == 0xf2a0_0000;
        (
            reg(a)? << 8 | if negative { 0xa0_0000 } else { 0 },
            off.unsigned_abs() as u32,
        )
    } else if op.test() {
        (reg(a)? << 16, imm(b)?)
    } else if op.unary() {
        (reg(a)? << 8, imm(b)?)
    } else {
        (reg(a)? << 8 | reg(b)? << 16, imm(c)?)
    };
    let bits = match op {
        Movw | Movt => {
            if v > 65535 {
                return Err(Error::Range);
            }
            fields |= (v & 0xf000) << 4;
            v & 4095
        }
        Addw | Subw | Adr => {
            if v > 4095 {
                return Err(Error::Range);
            }
            v
        }
        _ => {
            // Preserve a redundant A-profile zero on an unchanged value.
            if v == 0
                && i.profile.options & M_PROFILE == 0
                && matches!(payload(source(i)), 0x100 | 0x200 | 0x300)
            {
                payload(source(i))
            } else {
                compress(v)?
            }
        }
    };
    Ok(fields | (bits & 255) | (bits & 0x700) << 4 | (bits & 0x800) << 15)
}

/// Construct one wide instruction. The input state is the state immediately
/// before this instruction. Pass the default state outside an IT block.
#[cfg(feature = "asm")]
pub fn assemble(
    p: Profile,
    ip: u64,
    state: State,
    op: Op,
    ops: &[Operand<'_>],
) -> Result<Instruction<'static>> {
    validate(p, ip)?;
    if p.mode != 16 {
        return Err(Error::Profile);
    }
    if ops.len() > 3 || ops.contains(&Operand::None) {
        return Err(Error::Operand);
    }
    let mut request = Instruction::new(p, ip, &[], op.code(), "");
    request.operands[..ops.len()].copy_from_slice(ops);
    let pc = (ip as u32).wrapping_add(4);
    let word = op.code() | encode_bits(&request, pc)?;
    let mut i = Instruction::new(p, ip, &[], 0, "");
    thumb(&mut i, word, state)?;
    if i.code != op.code() || i.operands != request.operands {
        return Err(Error::Operand);
    }
    if !i.available {
        return Err(Error::Unsupported);
    }
    i.advance = 4;
    Ok(i)
}
