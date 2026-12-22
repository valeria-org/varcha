//! A32 Operand2, the shifter and flag behavior shared with wide Thumb forms.
use super::*;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
/// A32 four-bit condition code.
pub enum Condition32 {
    /// Equal (`Z == 1`).
    Eq,
    /// Not equal (`Z == 0`).
    Ne,
    /// Unsigned higher or same / carry set (`C == 1`).
    Hs,
    /// Unsigned lower / carry clear (`C == 0`).
    Lo,
    /// Minus / negative (`N == 1`).
    Mi,
    /// Plus / non-negative (`N == 0`).
    Pl,
    /// Overflow set (`V == 1`).
    Vs,
    /// Overflow clear (`V == 0`).
    Vc,
    /// Unsigned higher (`C == 1 && Z == 0`).
    Hi,
    /// Unsigned lower or same (`C == 0 || Z == 1`).
    Ls,
    /// Signed greater than or equal (`N == V`).
    Ge,
    /// Signed less than (`N != V`).
    Lt,
    /// Signed greater than (`Z == 0 && N == V`).
    Gt,
    /// Signed less than or equal (`Z == 1 || N != V`).
    Le,
    /// Always / unconditional.
    Al,
}

impl TryFrom<u8> for Condition32 {
    type Error = Error;
    fn try_from(value: u8) -> Result<Self> {
        use Condition32::*;
        [Eq, Ne, Hs, Lo, Mi, Pl, Vs, Vc, Hi, Ls, Ge, Lt, Gt, Le, Al]
            .get(usize::from(value))
            .copied()
            .ok_or(Error::Operand)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
/// Barrel-shifter operation for A32/T32 register operands.
pub enum Shift32 {
    /// Logical shift left.
    Lsl,
    /// Logical shift right.
    Lsr,
    /// Arithmetic shift right.
    Asr,
    /// Rotate right.
    Ror,
}

/// Right operand of an A32 data-processing instruction. Shift counts are
/// architectural values. Use 32 for LSR/ASR by 32 and Rrx for rotate extended.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum A32Rhs {
    /// A32 rotated 8-bit immediate value.
    Immediate(u32),
    /// Unshifted register operand.
    Reg(u8),
    /// Register shifted by an immediate count `(rm, shift, amount)`.
    Shifted(u8, Shift32, u8),
    /// Register shifted by a register count `(rm, shift, rs)`.
    ByRegister(u8, Shift32, u8),
    /// Register rotated right by one through carry.
    Rrx(u8),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
/// A32 data-processing opcode.
pub enum A32Op {
    /// Bitwise AND.
    And,
    /// Bitwise exclusive OR.
    Eor,
    /// Subtract.
    Sub,
    /// Reverse subtract.
    Rsb,
    /// Add.
    Add,
    /// Add with carry.
    Adc,
    /// Subtract with carry.
    Sbc,
    /// Reverse subtract with carry.
    Rsc,
    /// Test bits (AND, flags only).
    Tst,
    /// Test equivalence (EOR, flags only).
    Teq,
    /// Compare (SUB, flags only).
    Cmp,
    /// Compare negative (ADD, flags only).
    Cmn,
    /// Bitwise OR.
    Orr,
    /// Move.
    Mov,
    /// Bit clear (`rn & !rhs`).
    Bic,
    /// Bitwise NOT.
    Mvn,
}

/// Checked A32 data-processing input. Omit Rd on comparisons and tests, where
/// flags are mandatory. Omit Rn on MOV and MVN. PC-relative address calculation
/// uses ADR separately. PC may be read as an input except in a register-controlled shift.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct A32Data {
    /// Data-processing operation.
    pub op: A32Op,
    /// Whether the `S` bit updates APSR flags.
    pub set_flags: bool,
    /// Destination register (`None` for flag-only tests and compares).
    pub rd: Option<u8>,
    /// First source register (`None` for unary `MOV`/`MVN`).
    pub rn: Option<u8>,
    /// Second operand (immediate or shifted register).
    pub rhs: A32Rhs,
}

#[cfg(feature = "asm")]
fn build(p: Profile, ip: u64, w: u32) -> Result<Instruction<'static>> {
    if p.mode != 32 {
        return Err(Error::Profile);
    }
    validate(p, ip)?;
    let mut i = Instruction::new(p, ip, &[], 0, "");
    i.advance = 4;
    arm(&mut i, w)?;
    encode(&i, ip, &mut [0; 4])?;
    Ok(i)
}

/// Return a checked A32 instruction with a new predicate and recomputed effects.
/// The result has no borrowed source bytes. Unconditional BLX has no condition field.
#[cfg(feature = "asm")]
pub fn recondition(i: &Instruction<'_>, cc: Condition32) -> Result<Instruction<'static>> {
    if i.profile.mode != 32 {
        return Err(Error::Profile);
    }
    validate(i.profile, i.ip)?;
    let w = encode_arm(i, i.ip)?;
    if w >> 28 == 15 {
        return Err(Error::Operand);
    }
    encode(i, i.ip, &mut [0; 4])?;
    build(i.profile, i.ip, w & 0x0fff_ffff | (cc as u32) << 28)
}

#[cfg(feature = "asm")]
impl A32Data {
    /// Encode this data-processing instruction at `ip` with condition `cc`.
    pub fn assemble(self, p: Profile, ip: u64, cc: Condition32) -> Result<Instruction<'static>> {
        let reg = |n: u8| {
            if n < 15 {
                Ok(u32::from(n))
            } else {
                Err(Error::Operand)
            }
        };
        let source = |n: u8| if n == 15 { Ok(15u32) } else { reg(n) };
        let test = matches!(self.op, A32Op::Tst | A32Op::Teq | A32Op::Cmp | A32Op::Cmn);
        let mov = matches!(self.op, A32Op::Mov | A32Op::Mvn);
        if self.rd.is_none() != test || self.rn.is_none() != mov || test && !self.set_flags {
            return Err(Error::Operand);
        }
        if self.rn == Some(15)
            && (matches!(self.rhs, A32Rhs::ByRegister(..))
                || matches!(self.rhs, A32Rhs::Immediate(_))
                    && !self.set_flags
                    && matches!(self.op, A32Op::Add | A32Op::Sub))
        {
            return Err(Error::Operand);
        }
        let bits = match self.rhs {
            A32Rhs::Immediate(v) => 1 << 25 | rotated(v).ok_or(Error::Range)?,
            A32Rhs::Reg(m) => source(m)?,
            A32Rhs::Rrx(m) => source(m)? | 0x60,
            A32Rhs::Shifted(m, kind, amount) => {
                if kind == Shift32::Ror && amount == 0 {
                    return Err(Error::Range);
                }
                source(m)? | shift_bits(kind as u32, Imm(amount.into()))?
            }
            A32Rhs::ByRegister(m, kind, s) => reg(m)? | (kind as u32) << 5 | 16 | reg(s)? << 8,
        };
        let w = (cc as u32) << 28
            | (self.op as u32) << 21
            | u32::from(self.set_flags) << 20
            | reg(self.rd.unwrap_or(0))? << 12
            | source(self.rn.unwrap_or(0))? << 16
            | bits;
        build(p, ip, w)
    }
}

#[cfg(any(feature = "encode", feature = "format"))]
pub(crate) fn rotated(v: u32) -> Option<u32> {
    (0..16).find_map(|r| {
        let n = v.rotate_left(r * 2);
        (n <= 255).then_some(r << 8 | n)
    })
}

/// Assemble a predicable A32 ADR from an absolute 32-bit target. The
/// displacement must be representable by one modified immediate in
/// either direction. For a wide Thumb ADR use [thumb_imm::assemble].
#[cfg(feature = "asm")]
pub fn adr32(
    p: Profile,
    ip: u64,
    cc: Condition32,
    dest: u8,
    target: u32,
) -> Result<Instruction<'static>> {
    if p.mode != 32 {
        return Err(Error::Profile);
    }
    if dest > 14 {
        return Err(Error::Operand);
    }
    let delta = target.wrapping_sub((ip as u32).wrapping_add(8));
    let bits = adr_bits(&Instruction::new(p, ip, &[], 0, ""), delta)?;
    build(p, ip, (cc as u32) << 28 | bits | u32::from(dest) << 12)
}

// Keep an original redundant rotation or subtract-zero form if it
// still denotes the requested address. Encoding and explicit rendering
// must choose the same direction even for distances near 32-bit wrap.
#[cfg(any(feature = "encode", feature = "format"))]
fn adr_bits(i: &Instruction<'_>, delta: u32) -> Result<u32> {
    if let Ok(bytes) = <[u8; 4]>::try_from(i.bytes) {
        let w = if i.profile.options & BIG_ENDIAN != 0 {
            u32::from_be_bytes(bytes)
        } else {
            u32::from_le_bytes(bytes)
        };
        let value = (w & 255).rotate_right((w >> 8 & 15) * 2);
        if matches!(w & 0x0fff0000, 0x028f0000 | 0x024f0000)
            && (if w & 0x00800000 != 0 {
                value
            } else {
                value.wrapping_neg()
            }) == delta
        {
            return Ok(w & 0x0fff0fff);
        }
    }
    if let Some(v) = rotated(delta) {
        Ok(0x028f0000 | v)
    } else {
        Ok(0x024f0000 | rotated(delta.wrapping_neg()).ok_or(Error::Range)?)
    }
}

/// Explicit ADD/SUB spelling uses PC and the modified immediate. Arm's
/// preferred spelling for a subtract-zero ADR is SUB even in alias mode.
#[cfg(feature = "format")]
pub(crate) fn render_adr(
    i: &Instruction<'_>,
    o: &mut varcha_core::printing::Printer<'_, '_>,
    conditions: [&str; 16],
) -> Option<core::fmt::Result> {
    use crate::print::reg;
    use core::fmt::{self, Write};
    use varcha_core::printing::Role;
    let thumb = i.profile.mode == 16;
    let [Reg(d), To(target), ..] = i.operands else {
        return None;
    };
    let target = u32::try_from(target).ok()?;
    let (subtract, imm, rotation, wrap_sign) = if thumb {
        let pc = (i.ip as u32).wrapping_add(4) & !3;
        let delta = target.wrapping_sub(pc) as i32;
        let sub = delta < 0 || delta == 0 && thumb_imm::source(i) & 0xfbf0_8000 == 0xf2a0_0000;
        (sub, delta.unsigned_abs(), 0, false)
    } else {
        let delta = target.wrapping_sub((i.ip as u32).wrapping_add(8));
        let bits = adr_bits(i, delta).ok()?;
        let negative = bits & 0x00800000 == 0;
        let rot = (bits >> 8 & 15) * 2;
        let value = (bits & 255).rotate_right(rot);
        let (imm, rotation) = if rotated(value) == Some(bits & 4095) {
            (value, 0)
        } else {
            (bits & 255, rot)
        };
        (negative, imm, rotation, value >= 0x8000_0000)
    };
    if !(o.options.no_aliases || subtract && imm == 0 && rotation == 0 || wrap_sign) {
        return None;
    }
    let mut explicit = || -> fmt::Result {
        o.group(Role::Mnemonic, |o| {
            o.write_str(if subtract { "sub" } else { "add" })?;
            if thumb {
                o.write_char('w')?
            }
            if let Some(cc) = condition(i) {
                o.write_str(conditions[cc as usize])?
            }
            Ok(())
        })?;
        o.separator(true)?;
        o.operand(0);
        reg(o, d, false)?;
        o.separator(false)?;
        o.operand(1);
        reg(o, 15, false)?;
        o.write_str(", #")?;
        o.unsigned(imm.into())?;
        if rotation != 0 {
            o.write_str(", #")?;
            o.unsigned(rotation.into())?;
        }
        Ok(())
    };
    Some(explicit())
}

/// Append a nontrivial shift as a kind and a count. A register count reads
/// its low byte. Count zero there preserves incoming C on a logical S form.
pub(super) fn shift(i: &mut Instruction<'_>, w: u32, logical_flags: bool) {
    let kind = w >> 5 & 3;
    let amount = w >> 7 & 31;
    let by_reg = w & 16 != 0;
    if !by_reg && kind == 0 && amount == 0 {
        return;
    }
    let k = i.operands().len();
    i.operands[k] = Imm(kind.into());
    i.operands[k + 1] = if by_reg {
        i.effects.reads |= 1 << (k + 1);
        if logical_flags {
            i.effects.read |= CF
        }
        g(w >> 8)
    } else {
        if kind == 3 && amount == 0 {
            i.effects.read |= CF
        }
        Imm(if amount == 0 && matches!(kind, 1 | 2) {
            32
        } else {
            amount.into()
        })
    };
    if logical_flags {
        i.effects.written |= CF
    }
}

#[cfg(feature = "encode")]
fn shift_bits(kind: u32, amount: Operand<'_>) -> Result<u32> {
    let value = imm(amount)?;
    if !(match kind {
        0 | 3 => value <= 31,
        1 | 2 => (1..=32).contains(&value),
        _ => false,
    }) {
        return Err(Error::Range);
    }
    Ok(kind << 5 | (value & 31) << 7)
}

#[cfg(feature = "encode")]
pub(super) fn encode_shift(kind: Operand<'_>, amount: Operand<'_>) -> Result<u32> {
    if kind == Operand::None && amount == Operand::None {
        return Ok(0);
    }
    let k = imm(kind)?;
    if matches!(amount, Reg(_)) {
        if k > 3 || r(amount)? > 14 {
            return Err(Error::Operand);
        }
        Ok(k << 5 | 16 | r(amount)? << 8)
    } else {
        shift_bits(k, amount)
    }
}

pub(super) fn decode(i: &mut Instruction<'_>, w: u32, pc: u32) -> Result<()> {
    let d = w >> 12 & 15;
    let n = w >> 16 & 15;
    let m = w & 15;
    let immediate = w >> 25 & 1 != 0;
    let s = w >> 20 & 1 != 0;
    let op = (w >> 21 & 15) as usize;
    let test = (8..=11).contains(&op);
    let mov = matches!(op, 13 | 15);
    let by_reg = !immediate && w & 16 != 0;
    let value = (w as u8 as u32).rotate_right((w >> 8 & 15) * 2);
    if immediate && n == 15 && !s && matches!(op, 2 | 4) && d != 15 {
        let t = if op == 4 {
            pc.wrapping_add(value)
        } else {
            pc.wrapping_sub(value)
        };
        set(i, 0x028f0000, "adr", &[g(d), To(t.into())], 0, 1);
        return Ok(());
    }
    // Some combinations of the otherwise unused fields select other families.
    if test && (!s || d != 0)
        || mov && n != 0
        || by_reg && (n == 15 || m == 15 || w >> 8 & 15 == 15)
    {
        return Err(Error::Unsupported);
    }
    if d == 15 {
        if s || by_reg {
            return Err(Error::Unsupported);
        }
        i.flow = if op == 13 && w & 0x0200_0fff == 14 {
            Flow::Return
        } else {
            Flow::Indirect
        };
        i.modifiers |= INTERWORK;
    }
    let rhs = if immediate { Imm(value.into()) } else { g(m) };
    let name = if s && !test {
        [
            "ands", "eors", "subs", "rsbs", "adds", "adcs", "sbcs", "rscs", "", "", "", "", "orrs",
            "movs", "bics", "mvns",
        ][op]
    } else {
        [
            "and", "eor", "sub", "rsb", "add", "adc", "sbc", "rsc", "tst", "teq", "cmp", "cmn",
            "orr", "mov", "bic", "mvn",
        ][op]
    };
    let logical = matches!(op, 0 | 1 | 8 | 9 | 12..=15);
    if immediate {
        i.modifiers |= ((w >> 8 & 15) as u64) << 24
    }
    let mut code = w & 0x0ff0_0000;
    if by_reg {
        code |= 16
    }
    if test {
        set(
            i,
            code,
            name,
            &[g(n), rhs],
            if immediate { 1 } else { 3 },
            0,
        );
    } else if mov {
        set(
            i,
            code,
            name,
            &[g(d), rhs],
            if immediate { 0 } else { 2 },
            1,
        );
    } else {
        set(
            i,
            code,
            name,
            &[g(d), g(n), rhs],
            if immediate { 2 } else { 6 },
            1,
        );
    }
    if matches!(op, 5..=7) {
        i.effects.read |= CF
    }
    if s {
        i.effects.written = if logical { NF | ZF } else { NZCV };
        if logical && immediate && w & 0xf00 != 0 {
            if value >> 31 != 0 {
                i.effects.set = CF
            } else {
                i.effects.cleared = CF
            }
        }
    }
    if !immediate {
        shift(i, w, s && logical)
    }
    Ok(())
}

#[cfg(feature = "encode")]
pub(super) fn encode_data(i: &Instruction<'_>, pc: u32) -> Result<u32> {
    let [a, b, c, ..] = i.operands;
    let code = i.code;
    if code == 0x028f0000 {
        let delta = delta(b, pc)? as u32;
        let bits = adr_bits(i, delta)?;
        return Ok(bits | r(a)? << 12);
    }
    let (regs, val, k) = match code >> 21 & 15 {
        8..=11 => (r(a)? << 16, b, 2),
        13 | 15 => (r(a)? << 12, b, 2),
        _ => (r(a)? << 12 | r(b)? << 16, c, 3),
    };
    let rhs = if code >> 25 & 1 != 0 {
        let rot = (i.modifiers >> 24 & 15) as u32;
        let v = imm(val)?.rotate_left(rot * 2);
        if v > 255 {
            return Err(Error::Range);
        }
        rot << 8 | v
    } else {
        r(val)? | encode_shift(i.operands[k], i.operands[k + 1])?
    };
    Ok(code | regs | rhs)
}
