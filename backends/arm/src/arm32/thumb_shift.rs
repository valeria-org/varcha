//! T32 shifted-register arithmetic and logic, including the MOV shift aliases.
//! An omitted shift means LSL by zero. Explicit shift operands are the numeric
//! [Shift32] kind and the architectural amount. ROR by zero is RRX.
use super::*;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u32)]
/// Wide Thumb shifted-register data-processing form key.
pub enum Op {
    /// Wide Thumb shifted-register `and` form.
    And = 0xea00_0000,
    /// Wide Thumb shifted-register `ands` form.
    Ands = 0xea10_0000,
    /// Wide Thumb shifted-register `tst` form.
    Tst = 0xea10_0f00,
    /// Wide Thumb shifted-register `bic` form.
    Bic = 0xea20_0000,
    /// Wide Thumb shifted-register `bics` form.
    Bics = 0xea30_0000,
    /// Wide Thumb shifted-register `orr` form.
    Orr = 0xea40_0000,
    /// Wide Thumb shifted-register `orrs` form.
    Orrs = 0xea50_0000,
    /// Wide Thumb shifted-register `mov` form.
    Mov = 0xea4f_0000,
    /// Wide Thumb shifted-register `movs` form.
    Movs = 0xea5f_0000,
    /// Wide Thumb shifted-register `orn` form.
    Orn = 0xea60_0000,
    /// Wide Thumb shifted-register `orns` form.
    Orns = 0xea70_0000,
    /// Wide Thumb shifted-register `mvn` form.
    Mvn = 0xea6f_0000,
    /// Wide Thumb shifted-register `mvns` form.
    Mvns = 0xea7f_0000,
    /// Wide Thumb shifted-register `eor` form.
    Eor = 0xea80_0000,
    /// Wide Thumb shifted-register `eors` form.
    Eors = 0xea90_0000,
    /// Wide Thumb shifted-register `teq` form.
    Teq = 0xea90_0f00,
    /// Wide Thumb shifted-register `add` form.
    Add = 0xeb00_0000,
    /// Wide Thumb shifted-register `adds` form.
    Adds = 0xeb10_0000,
    /// Wide Thumb shifted-register `cmn` form.
    Cmn = 0xeb10_0f00,
    /// Wide Thumb shifted-register `adc` form.
    Adc = 0xeb40_0000,
    /// Wide Thumb shifted-register `adcs` form.
    Adcs = 0xeb50_0000,
    /// Wide Thumb shifted-register `sbc` form.
    Sbc = 0xeb60_0000,
    /// Wide Thumb shifted-register `sbcs` form.
    Sbcs = 0xeb70_0000,
    /// Wide Thumb shifted-register `sub` form.
    Sub = 0xeba0_0000,
    /// Wide Thumb shifted-register `subs` form.
    Subs = 0xebb0_0000,
    /// Wide Thumb shifted-register `cmp` form.
    Cmp = 0xebb0_0f00,
    /// Wide Thumb shifted-register `rsb` form.
    Rsb = 0xebc0_0000,
    /// Wide Thumb shifted-register `rsbs` form.
    Rsbs = 0xebd0_0000,
}
use Op::*;

/// Base spellings sorted by numeric form code for binary lookup.
pub const FORMS: [(Op, &str); 28] = [
    (And, "and.w"),
    (Ands, "ands.w"),
    (Tst, "tst.w"),
    (Bic, "bic.w"),
    (Bics, "bics.w"),
    (Orr, "orr.w"),
    (Mov, "mov.w"),
    (Orrs, "orrs.w"),
    (Movs, "movs.w"),
    (Orn, "orn"),
    (Mvn, "mvn.w"),
    (Orns, "orns"),
    (Mvns, "mvns.w"),
    (Eor, "eor.w"),
    (Eors, "eors.w"),
    (Teq, "teq.w"),
    (Add, "add.w"),
    (Adds, "adds.w"),
    (Cmn, "cmn.w"),
    (Adc, "adc.w"),
    (Adcs, "adcs.w"),
    (Sbc, "sbc.w"),
    (Sbcs, "sbcs.w"),
    (Sub, "sub.w"),
    (Subs, "subs.w"),
    (Cmp, "cmp.w"),
    (Rsb, "rsb"),
    (Rsbs, "rsbs"),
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
    pub const fn code(self) -> u32 {
        self as u32
    }
    fn test(self) -> bool {
        matches!(self, Tst | Teq | Cmn | Cmp)
    }
    fn unary(self) -> bool {
        matches!(self, Mov | Movs | Mvn | Mvns)
    }
}

fn lookup(code: u32) -> Option<(Op, &'static str)> {
    let index = FORMS
        .binary_search_by_key(&code, |(op, _)| op.code())
        .ok()?;
    Some(FORMS[index])
}

pub(super) fn recognize(p: Profile, w: u32) -> Result<u32> {
    let n = w >> 16 & 15;
    let d = w >> 8 & 15;
    let m = w & 15;
    let code =
        (w & 0xfff0_8000) | if d == 15 { 0xf00 } else { 0 } | if n == 15 { 0xf0000 } else { 0 };
    if m == 15 {
        return Err(Error::Invalid);
    }
    let Some((op, _)) = lookup(code) else {
        return Err(match w >> 21 & 15 {
            5..=7 | 9 | 12 | 15 => Error::Unsupported,
            _ => Error::Invalid,
        });
    };
    let kind = w >> 4 & 3;
    let amount = w >> 10 & 28 | w >> 6 & 3;
    if p.options & M_PROFILE != 0 {
        let bad_sp = if op == Mov && kind == 0 && amount == 0 {
            d == 13 && m == 13
        } else if m == 13 {
            true
        } else if n == 13 {
            !matches!(op, Add | Adds | Sub | Subs | Cmn | Cmp)
                || d == 13 && (kind != 0 || amount > 3)
        } else {
            d == 13
        };
        if bad_sp {
            return Err(Error::Invalid);
        }
    }
    Ok(code)
}

pub(crate) fn decode(i: &mut Instruction<'_>, w: u32) -> Result<()> {
    let n = w >> 16 & 15;
    let d = w >> 8 & 15;
    let m = w & 15;
    let code =
        (w & 0xfff0_8000) | if d == 15 { 0xf00 } else { 0 } | if n == 15 { 0xf0000 } else { 0 };
    if m == 15 {
        return Err(Error::Invalid);
    }
    let Some((op, name)) = lookup(code) else {
        return Err(match w >> 21 & 15 {
            5..=7 | 9 | 12 | 15 => Error::Unsupported,
            _ => Error::Invalid,
        });
    };
    let kind = w >> 4 & 3;
    let amount = w >> 10 & 28 | w >> 6 & 3;
    if i.profile.options & M_PROFILE != 0 {
        // DDI0553B.v C2.4.4, C2.4.120 and C2.4.238. The MOV T3
        // exception permits a single SP only without a shift or flag write.
        let bad_sp = if op == Mov && kind == 0 && amount == 0 {
            d == 13 && m == 13
        } else if m == 13 {
            true
        } else if n == 13 {
            !matches!(op, Add | Adds | Sub | Subs | Cmn | Cmp)
                || d == 13 && (kind != 0 || amount > 3)
        } else {
            d == 13
        };
        if bad_sp {
            return Err(Error::Invalid);
        }
    }
    if op.test() {
        set(i, code, name, &[g(n), g(m)], 3, 0);
    } else if op.unary() {
        set(i, code, name, &[g(d), g(m)], 2, 1);
    } else {
        set(i, code, name, &[g(d), g(n), g(m)], 6, 1);
    }
    if matches!(op, Adc | Adcs | Sbc | Sbcs) {
        i.effects.read |= CF;
    }
    let s = w & (1 << 20) != 0;
    let logical = w & (1 << 24) == 0;
    if s {
        i.effects.written = if logical { NF | ZF } else { NZCV };
    }
    data::shift(i, amount << 7 | kind << 5, s && logical);
    Ok(())
}

#[cfg(feature = "encode")]
pub(crate) fn encode_bits(i: &Instruction<'_>) -> Result<u32> {
    let op = Op::of(i).ok_or(Error::Operand)?;
    let [a, b, c, _, _] = i.operands;
    let reg = |arg| match arg {
        Reg(n @ 0..=14) => Ok(u32::from(n)),
        _ => Err(Error::Operand),
    };
    let (regs, k) = if op.test() {
        (reg(a)? << 16 | reg(b)?, 2)
    } else if op.unary() {
        (reg(a)? << 8 | reg(b)?, 2)
    } else {
        (reg(a)? << 8 | reg(b)? << 16 | reg(c)?, 3)
    };
    let bits = data::encode_shift(i.operands[k], i.operands[k + 1])?;
    if bits & 16 != 0 {
        return Err(Error::Operand);
    }
    Ok(regs | (bits & 0x1e0) >> 1 | (bits & 0xe00) << 3)
}

/// Build a shifted operand instruction using typed register numbers.
/// Supply no destination for TST/TEQ/CMN/CMP, and no left operand
/// for MOV/MVN. All other operations require both registers.
#[cfg(feature = "asm")]
impl Op {
    /// Construct and encode a wide Thumb shifted-register instruction.
    pub fn build(
        self,
        p: Profile,
        ip: u64,
        state: State,
        args: Args,
    ) -> Result<Instruction<'static>> {
        let reg = |r: u8| Reg(u16::from(r));
        let m = reg(args.rm);
        let mut ops = [Operand::None; 5];
        let k = match (args.rd, args.rn) {
            (None, Some(n)) if self.test() => {
                ops[..2].copy_from_slice(&[reg(n), m]);
                2
            }
            (Some(d), None) if self.unary() => {
                ops[..2].copy_from_slice(&[reg(d), m]);
                2
            }
            (Some(d), Some(n)) if !self.test() && !self.unary() => {
                ops[..3].copy_from_slice(&[reg(d), reg(n), m]);
                3
            }
            _ => return Err(Error::Operand),
        };
        if args.shift == Shift32::Lsl && args.amount == 0 {
            return assemble(p, ip, state, self, &ops[..k]);
        }
        ops[k] = Imm(args.shift as u64);
        ops[k + 1] = Imm(u64::from(args.amount));
        assemble(p, ip, state, self, &ops[..k + 2])
    }
}

/// Architectural register numbers and shift. The shift amount for LSR and
/// ASR ranges from 1 through 32. Use ROR with amount zero for RRX.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Args {
    /// Destination register (`None` for flag-only forms).
    pub rd: Option<u8>,
    /// First source register (`None` for unary `MOV`/`MVN`).
    pub rn: Option<u8>,
    /// Shifted source register number.
    pub rm: u8,
    /// Barrel-shift operation applied to `rm`.
    pub shift: Shift32,
    /// Immediate shift count.
    pub amount: u8,
}

/// Reconstruct a decoded operand list, optionally in an IT block.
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
    if ops.len() > 5 || ops.contains(&Operand::None) {
        return Err(Error::Operand);
    }
    let mut request = Instruction::new(p, ip, &[], op.code(), "");
    request.operands[..ops.len()].copy_from_slice(ops);
    let word = op.code() | encode_bits(&request)?;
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
