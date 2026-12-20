//! A32 and wide T32 integer media, saturation, bitfields and products.
//! The default A-profile includes DSP. For M-profile select DSP or MVE.
//! Without either option DSP words retain their structure with
//! `available = false`. Use [Op::requires_dsp] to identify these forms.
use super::*;
use Shape::*;
mod forms;
use forms::*;
#[cfg(feature = "encode")]
mod encode;

/// Sticky APSR.Q. May become set on saturation or signed overflow.
pub const Q: u32 = 1 << 4;
/// `APSR.GE[3:0]` in the compact status mask. Bit 5 represents `GE[0]`.
pub const GE: u32 = 15 << 5;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Shape {
    Parallel,
    Ge,
    Select,
    Qadd,
    Unary,
    Shift,
    Acc,
    AccQ,
    Product,
    ProductQ,
    Long,
    LongAcc,
    Extend,
    ExtendAdd,
    Pack,
    Sat,
    Sat16,
    Extract,
    Clear,
    Insert,
    Trap,
}

/// One named operation, independent of byte order and execution state.
/// Use [Op::named] for the lowercase base name and [Op::of] for a decoded
/// record. Narrow Thumb encodings are outside this module.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Op {
    name: &'static str,
    arm: u32,
    thumb: u32,
    shape: Shape,
}

impl Op {
    const fn new(name: &'static str, arm: u32, thumb: u32, shape: Shape) -> Self {
        Self {
            name,
            arm,
            thumb,
            shape,
        }
    }
    /// Iterate over the distinct operations in this module.
    pub fn all() -> impl Iterator<Item = Self> {
        [PARALLEL, MISC, PRODUCT, LONG, EXTEND, IMMEDIATE, SHIFT]
            .into_iter()
            .flatten()
            .copied()
    }
    /// Look up an A32/T32 media or DSP form by mnemonic.
    pub fn named(name: &str) -> Option<Self> {
        Self::all().find(|f| f.name == name)
    }
    /// Base assembler mnemonic.
    pub const fn name(self) -> &'static str {
        self.name
    }
    /// Canonical form key. Width-forcing suffixes in Thumb assembly do not
    /// alter this key. Register shifts here describe only the wide T32 form.
    pub fn code(self, p: Profile) -> Option<u32> {
        match (p.target, p.mode) {
            (Target::Arm, 32) if self.arm != 0 => Some(self.arm),
            (Target::Arm, 16) if !thumb16::baseline(p) || thumb16::baseline_wide(self.thumb) => {
                Some(self.thumb)
            }
            _ => None,
        }
    }
    /// Recover the media or DSP form of `i`.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        let f = find(i.code, i.profile.mode == 16)?;
        (f.code(i.profile) == Some(i.code)).then_some(f)
    }
    /// Whether M-profile requires [`DSP`] (or [`MVE`]) for this form.
    pub fn requires_dsp(self) -> bool {
        match self.shape {
            Ge | Parallel | Select | Qadd | Pack | Sat16 | ExtendAdd | ProductQ | AccQ => true,
            Extend => matches!(self.name, "sxtb16" | "uxtb16"),
            Acc | Product | LongAcc => !matches!(
                self.name,
                "mul" | "mla" | "mls" | "sdiv" | "udiv" | "smlal" | "umlal"
            ),
            _ => false,
        }
    }
    fn enabled(self, p: Profile) -> bool {
        p.options & M_PROFILE == 0 || p.options & (MVE | DSP) != 0 || !self.requires_dsp()
    }
    fn spelling(self, thumb: bool) -> &'static str {
        if !thumb {
            return self.name;
        }
        match self.name {
            "rev" => "rev.w",
            "rev16" => "rev16.w",
            "revsh" => "revsh.w",
            "udf" => "udf.w",
            "sxth" => "sxth.w",
            "uxth" => "uxth.w",
            "sxtb" => "sxtb.w",
            "uxtb" => "uxtb.w",
            "lsl" => "lsl.w",
            "lsls" => "lsls.w",
            "lsr" => "lsr.w",
            "lsrs" => "lsrs.w",
            "asr" => "asr.w",
            "asrs" => "asrs.w",
            "ror" => "ror.w",
            "rors" => "rors.w",
            _ => self.name,
        }
    }
}

// Select a small group first. For multiply, extend and insert, the more
// specific alias precedes the form where the same four bits are a register.
fn find(w: u32, t: bool) -> Option<Op> {
    let group = if t {
        match w >> 24 {
            0xfa if w & 0x0080_0080 == 0x0080_0000 => PARALLEL,
            0xfa if w & 0x0080_0080 == 0x0080_0080 => MISC,
            0xfa if w & 0x80 != 0 => EXTEND,
            0xfa => SHIFT,
            0xfb if w & 0x0080_0000 == 0 => PRODUCT,
            0xfb => LONG,
            0xea if w >> 20 == 0xeac => IMMEDIATE,
            0xf3 if w & 0x8000 == 0 => IMMEDIATE,
            0xf7 if w & 0xfff0_f000 == 0xf7f0_a000 => IMMEDIATE,
            _ => return None,
        }
    } else {
        match w >> 24 {
            0 if w & 0xf0 == 0x90 && matches!(w >> 20, 0 | 2 | 6) => PRODUCT,
            0 if w & 0xf0 == 0x90 => LONG,
            1 if w & 0x90 == 0x80 && w >> 20 == 0x14 => LONG,
            1 if w & 0x90 == 0x80 => PRODUCT,
            1 if w & 0xff0 == 0x50 || w & 0x0fff_0ff0 == 0x016f_0f10 => MISC,
            6 | 7 if w & 16 == 0 => return None,
            6 if w & 0x0080_0000 == 0 => PARALLEL,
            6 if w & 0x3f0 == 0x70 => EXTEND,
            6 if matches!(w & 0x0ff0_0ff0, 0x06a0_0f30 | 0x06e0_0f30) => IMMEDIATE,
            6 if matches!(w & 0xff0, 0xfb0 | 0xf30) => MISC,
            6 => IMMEDIATE,
            7 if w >> 20 >= 0x7a => IMMEDIATE,
            7 if matches!(w >> 20, 0x71 | 0x73 | 0x74) => LONG,
            7 => PRODUCT,
            _ => return None,
        }
    };
    group.iter().copied().find(|f| {
        let (a, b) = match f.shape {
            Ge | Parallel | Select | Qadd | Shift => (0x0ff0_0ff0, 0xfff0_f0f0),
            Unary => (0x0fff_0ff0, 0xfff0_f0f0),
            Product | ProductQ => (0x0ff0_f0f0, 0xfff0_f0f0),
            Acc | AccQ | Long | LongAcc => (0x0ff0_00f0, 0xfff0_00f0),
            Extend => (0x0fff_03f0, 0xffff_f0c0),
            ExtendAdd => (0x0ff0_03f0, 0xfff0_f0c0),
            Pack => (0x0ff0_0070, 0xfff0_8030),
            Sat16 => (0x0ff0_0ff0, 0xfff0_f0f0),
            Sat => (0x0fe0_0030, 0xffd0_8020),
            Clear => (0x0fe0_007f, 0xffff_8020),
            Insert | Extract => (0x0fe0_0070, 0xfff0_8020),
            Trap => (0x0ff0_00f0, 0xfff0_f000),
        };
        if t { w & b == f.thumb } else { w & a == f.arm }
    })
}

pub(crate) fn decode(i: &mut Instruction<'_>, w: u32) -> Option<Result<()>> {
    let t = i.profile.mode == 16;
    let f = find(w, t)?;
    Some(unpack(i, w, f, t))
}

fn unpack(i: &mut Instruction<'_>, w: u32, f: Op, t: bool) -> Result<()> {
    let code = if t { f.thumb } else { f.arm };
    let name = f.spelling(t);
    let g = |n| Reg((n & 15u32) as u16);
    let a = g(w >> 12);
    let n = g(w >> 16);
    let m = g(w);
    let s = g(w >> 8);
    let (d, src, amount, field) = if t {
        (s, n, (w >> 10 & 28) | (w >> 6 & 3), w & 31)
    } else {
        (a, m, w >> 7 & 31, w >> 16 & 31)
    };
    let v = |x: u32| Imm(u64::from(x));
    use Shape::*;
    match f.shape {
        Parallel | Ge | Select | Shift => {
            set(i, code, name, &[d, n, m], 6, 1);
            match f.shape {
                Ge => i.effects.written = GE,
                Select => i.effects.read |= GE,
                Shift if w & (1 << 20) != 0 => {
                    // A count whose low byte is zero preserves the carry.
                    i.effects.read |= CF;
                    i.effects.written = NF | ZF | CF;
                }
                _ => {}
            }
        }
        Qadd => set(i, code, name, &[d, m, n], 6, 1),
        Unary => {
            if t && n != m {
                return Err(Error::Invalid);
            }
            set(i, code, name, &[d, m], 2, 1);
        }
        Acc | AccQ | Product | ProductQ | Long | LongAcc => {
            let (dst, x, y) = if t { (s, n, m) } else { (n, m, s) };
            match f.shape {
                Long | LongAcc => {
                    if dst == a {
                        return Err(Error::Invalid);
                    }
                    set(
                        i,
                        code,
                        name,
                        &[a, dst, x, y],
                        if f.shape == LongAcc { 15 } else { 12 },
                        3,
                    );
                }
                Acc | AccQ => set(i, code, name, &[dst, x, y, a], 14, 1),
                _ => set(i, code, name, &[dst, x, y], 6, 1),
            }
        }
        Extend | ExtendAdd => {
            let rot = v((w >> if t { 4 } else { 10 } & 3) * 8);
            if f.shape == Extend {
                set(i, code, name, &[d, m, rot], 2, 1);
            } else {
                set(i, code, name, &[d, n, m, rot], 6, 1);
            }
        }
        Pack => {
            let amount = if amount == 0 && f.name == "pkhtb" {
                32
            } else {
                amount
            };
            set(i, code, name, &[d, n, m, v(amount)], 6, 1);
        }
        Sat | Sat16 => {
            let bits = v(field + u32::from(f.arm & 0x0040_0000 == 0));
            if f.shape == Sat16 {
                set(i, code, name, &[d, bits, src], 4, 1);
            } else {
                let right = w & if t { 1 << 21 } else { 1 << 6 } != 0;
                // Zero in the T32 ASR count selects SAT16, so the high
                // saturation bit has to be clear (checked by its own mask).
                if right && amount == 0 && t {
                    return Err(Error::Invalid);
                }
                let amount = if right && amount == 0 { 32 } else { amount };
                set(
                    i,
                    code,
                    name,
                    &[d, bits, src, v(if right { 2 } else { 0 }), v(amount)],
                    4,
                    1,
                );
            }
        }
        Clear | Insert | Extract => {
            let lsb = v(amount);
            if f.shape == Extract {
                if field + amount >= 32 {
                    return Err(Error::Invalid);
                }
                set(i, code, name, &[d, src, lsb, v(field + 1)], 2, 1);
            } else {
                if field < amount {
                    return Err(Error::Invalid);
                }
                let width = v(field + 1 - amount);
                if f.shape == Clear {
                    set(i, code, name, &[d, lsb, width], 1, 1);
                } else {
                    set(i, code, name, &[d, src, lsb, width], 3, 1);
                }
            }
        }
        Trap => {
            if condition(i).is_some() {
                return Err(Error::Invalid);
            }
            let operand = if t {
                w >> 4 & 0xf000 | w & 4095
            } else {
                w >> 4 & 0xfff0 | w & 15
            };
            set(i, code, name, &[v(operand)], 0, 0);
            i.flow = Flow::Trap;
        }
    }
    if i.operands()
        .iter()
        .any(|op| *op == Reg(15) || *op == Reg(13) && i.profile.options & M_PROFILE != 0)
    {
        return Err(Error::Invalid);
    }
    if matches!(f.shape, Qadd | AccQ | ProductQ | Sat | Sat16) {
        i.effects.read |= Q;
        i.effects.written |= Q;
    }
    i.available = f.enabled(i.profile);
    Ok(())
}

#[cfg(feature = "encode")]
pub(crate) fn pack(i: &Instruction<'_>) -> Option<Result<u32>> {
    Op::of(i).map(|op| encode::bits(op, i))
}

/// Typed arguments in assembly order. Register numbers use the AArch32
/// bank. Counts are architectural quantities, before any field bias.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Args {
    /// Rd, Rm.
    Unary(u8, u8),
    /// Rd, Rn, Rm, including non-accumulating products.
    Binary(u8, u8, u8),
    /// Rd, Rn, Rm, Ra.
    Accumulate(u8, u8, u8, u8),
    /// RdLo, RdHi, Rn, Rm.
    Long(u8, u8, u8, u8),
    /// Rd, Rn, Rm, shift amount. PKHBT selects LSL, PKHTB selects ASR.
    Pack(u8, u8, u8, u8),
    /// Rd, saturation width, Rn, LSL or ASR, shift amount.
    Saturate(u8, u8, u8, Shift32, u8),
    /// Rd, saturation width, Rn.
    Saturate16(u8, u8, u8),
    /// Rd, optional addend, Rm, rotation in bits.
    Extend(u8, Option<u8>, u8, u8),
    /// Rd, source (absent for BFC), low bit, width.
    Bitfield(u8, Option<u8>, u8, u8),
    /// UDF's 16-bit payload.
    Undefined(u16),
}
