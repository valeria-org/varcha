//! POWER10 Matrix-Multiply Assist, Power ISA 3.1C Book I §§7.2.1.3, 7.6.2.12.
//! All forms use the normal [super::encoding] and [super::effects] queries.
//! [info] adds decoded masks, accumulator dependencies and VSR invalidation.
//! A valid instruction need not be preceded by an initializer in the input.
//! Accumulator contents are execution state, separate from the decoder state.
use super::*;

pub(super) const PREFIX: u32 = 0x0790_0000;
pub(super) const SUFFIX: u32 = 59 << 26;
const MOVE: u32 = 31 << 26 | 177 << 1;

/// An MMA outer-product operation. Its XX3 selector is common to the
/// unprefixed form and the masked prefix/suffix pair.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Ger(u8);

/// MMA GER operation `xvi4ger8`.
pub const XVI4GER8: Ger = Ger(35);
/// MMA GER operation `xvi4ger8pp`.
pub const XVI4GER8PP: Ger = Ger(34);
/// MMA GER operation `xvi8ger4`.
pub const XVI8GER4: Ger = Ger(3);
/// MMA GER operation `xvi8ger4pp`.
pub const XVI8GER4PP: Ger = Ger(2);
/// MMA GER operation `xvi8ger4spp`.
pub const XVI8GER4SPP: Ger = Ger(99);
/// MMA GER operation `xvi16ger2`.
pub const XVI16GER2: Ger = Ger(75);
/// MMA GER operation `xvi16ger2pp`.
pub const XVI16GER2PP: Ger = Ger(107);
/// MMA GER operation `xvi16ger2s`.
pub const XVI16GER2S: Ger = Ger(43);
/// MMA GER operation `xvi16ger2spp`.
pub const XVI16GER2SPP: Ger = Ger(42);
/// MMA GER operation `xvbf16ger2`.
pub const XVBF16GER2: Ger = Ger(51);
/// MMA GER operation `xvbf16ger2pp`.
pub const XVBF16GER2PP: Ger = Ger(50);
/// MMA GER operation `xvbf16ger2pn`.
pub const XVBF16GER2PN: Ger = Ger(178);
/// MMA GER operation `xvbf16ger2np`.
pub const XVBF16GER2NP: Ger = Ger(114);
/// MMA GER operation `xvbf16ger2nn`.
pub const XVBF16GER2NN: Ger = Ger(242);
/// MMA GER operation `xvf16ger2`.
pub const XVF16GER2: Ger = Ger(19);
/// MMA GER operation `xvf16ger2pp`.
pub const XVF16GER2PP: Ger = Ger(18);
/// MMA GER operation `xvf16ger2pn`.
pub const XVF16GER2PN: Ger = Ger(146);
/// MMA GER operation `xvf16ger2np`.
pub const XVF16GER2NP: Ger = Ger(82);
/// MMA GER operation `xvf16ger2nn`.
pub const XVF16GER2NN: Ger = Ger(210);
/// MMA GER operation `xvf32ger`.
pub const XVF32GER: Ger = Ger(27);
/// MMA GER operation `xvf32gerpp`.
pub const XVF32GERPP: Ger = Ger(26);
/// MMA GER operation `xvf32gerpn`.
pub const XVF32GERPN: Ger = Ger(154);
/// MMA GER operation `xvf32gernp`.
pub const XVF32GERNP: Ger = Ger(90);
/// MMA GER operation `xvf32gernn`.
pub const XVF32GERNN: Ger = Ger(218);
/// MMA GER operation `xvf64ger`.
pub const XVF64GER: Ger = Ger(59);
/// MMA GER operation `xvf64gerpp`.
pub const XVF64GERPP: Ger = Ger(58);
/// MMA GER operation `xvf64gerpn`.
pub const XVF64GERPN: Ger = Ger(186);
/// MMA GER operation `xvf64gernp`.
pub const XVF64GERNP: Ger = Ger(122);
/// MMA GER operation `xvf64gernn`.
pub const XVF64GERNN: Ger = Ger(250);

/// Accumulator moves and initialization. XXMFACC consumes an accumulator
/// and defines four VSRs. XXMTACC performs the reverse transfer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Move {
    /// Move from accumulator to four VSRs (`xxmfacc`).
    From = 0,
    /// Move from four VSRs to accumulator (`xxmtacc`).
    To = 1,
    /// Zero-initialize accumulator (`xxsetaccz`).
    Zero = 3,
}

impl Move {
    /// Return the numeric form ID of this accumulator move/init operation.
    pub const fn code(self) -> u32 {
        MOVE | (self as u32) << 16
    }
}

/// Logical mask values in assembly order. X and Y enable rows and columns.
/// Rank-one operations have no product mask, including in the prefixed form.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Masks {
    /// 4-bit row mask (`XMSK`).
    pub x: u8,
    /// 4-bit (or 2-bit for FP64) column mask (`YMSK`).
    pub y: u8,
    /// Optional product mask (`PMSK`) for ranks higher than 1.
    pub products: Option<u8>,
}

impl Ger {
    fn names(self) -> Option<(&'static str, &'static str)> {
        Some(match self {
            XVI4GER8 => ("xvi4ger8", "pmxvi4ger8"),
            XVI4GER8PP => ("xvi4ger8pp", "pmxvi4ger8pp"),
            XVI8GER4 => ("xvi8ger4", "pmxvi8ger4"),
            XVI8GER4PP => ("xvi8ger4pp", "pmxvi8ger4pp"),
            XVI8GER4SPP => ("xvi8ger4spp", "pmxvi8ger4spp"),
            XVI16GER2 => ("xvi16ger2", "pmxvi16ger2"),
            XVI16GER2PP => ("xvi16ger2pp", "pmxvi16ger2pp"),
            XVI16GER2S => ("xvi16ger2s", "pmxvi16ger2s"),
            XVI16GER2SPP => ("xvi16ger2spp", "pmxvi16ger2spp"),
            XVBF16GER2 => ("xvbf16ger2", "pmxvbf16ger2"),
            XVBF16GER2PP => ("xvbf16ger2pp", "pmxvbf16ger2pp"),
            XVBF16GER2PN => ("xvbf16ger2pn", "pmxvbf16ger2pn"),
            XVBF16GER2NP => ("xvbf16ger2np", "pmxvbf16ger2np"),
            XVBF16GER2NN => ("xvbf16ger2nn", "pmxvbf16ger2nn"),
            XVF16GER2 => ("xvf16ger2", "pmxvf16ger2"),
            XVF16GER2PP => ("xvf16ger2pp", "pmxvf16ger2pp"),
            XVF16GER2PN => ("xvf16ger2pn", "pmxvf16ger2pn"),
            XVF16GER2NP => ("xvf16ger2np", "pmxvf16ger2np"),
            XVF16GER2NN => ("xvf16ger2nn", "pmxvf16ger2nn"),
            XVF32GER => ("xvf32ger", "pmxvf32ger"),
            XVF32GERPP => ("xvf32gerpp", "pmxvf32gerpp"),
            XVF32GERPN => ("xvf32gerpn", "pmxvf32gerpn"),
            XVF32GERNP => ("xvf32gernp", "pmxvf32gernp"),
            XVF32GERNN => ("xvf32gernn", "pmxvf32gernn"),
            XVF64GER => ("xvf64ger", "pmxvf64ger"),
            XVF64GERPP => ("xvf64gerpp", "pmxvf64gerpp"),
            XVF64GERPN => ("xvf64gerpn", "pmxvf64gerpn"),
            XVF64GERNP => ("xvf64gernp", "pmxvf64gernp"),
            XVF64GERNN => ("xvf64gernn", "pmxvf64gernn"),
            _ => return None,
        })
    }

    /// The compact ID uses the MMIRR prefix and the XX3 XO field for a pair.
    pub const fn code(self, masked: bool) -> u32 {
        (if masked { PREFIX } else { SUFFIX }) | (self.0 as u32) << 3
    }
    /// Return the outer-product rank (`1`, `2`, `4`, or `8`).
    pub const fn rank(self) -> u8 {
        match self {
            XVI4GER8 | XVI4GER8PP => 8,
            XVI8GER4 | XVI8GER4PP | XVI8GER4SPP => 4,
            _ if matches!(self.0 & 63, 26 | 27 | 58 | 59) => 1,
            _ => 2,
        }
    }
    /// Two for FP64 (XA names an even pair), four otherwise.
    pub const fn columns(self) -> u8 {
        if matches!(self.0 & 63, 58 | 59) { 2 } else { 4 }
    }
    /// Return whether this operation performs saturating integer accumulation.
    pub const fn saturates(self) -> bool {
        matches!(self, XVI8GER4SPP | XVI16GER2S | XVI16GER2SPP)
    }
    /// Return whether this operation reads and accumulates into the existing accumulator.
    pub const fn accumulates(self) -> bool {
        self.0 & 1 == 0 || matches!(self, XVI16GER2PP | XVI8GER4SPP)
    }
    /// Return whether this operation performs floating-point arithmetic.
    pub const fn floating_point(self) -> bool {
        matches!(self.0 & 63, 18 | 19 | 26 | 27 | 50 | 51 | 58 | 59)
    }

    /// Check XMSK, YMSK and PMSK and build the last two generic operands.
    /// Rank one uses separate X and Y immediates. Higher ranks encode the
    /// four-bit X and Y masks in one byte (X in the high nibble), then PMSK.
    pub fn mask_operands(self, m: Masks) -> Result<[Operand<'static>; 2]> {
        if m.x > 15 || m.y >= 1 << self.columns() {
            return Err(Error::Operand);
        }
        let (x, y) = (u64::from(m.x), u64::from(m.y));
        match (self.rank(), m.products) {
            (1, None) => Ok([Imm(x), Imm(y)]),
            (2 | 4 | 8, Some(p)) if u16::from(p) < 1 << self.rank() => {
                Ok([Imm(x << 4 | y), Imm(p.into())])
            }
            _ => Err(Error::Operand),
        }
    }

    fn fields(self, masked: bool) -> &'static [Field] {
        if !masked {
            return &[At, Xa, Xb];
        }
        match self.rank() {
            8 => &[At, Xa, Xb, PxU(0, 8), PxU(8, 8)],
            4 => &[At, Xa, Xb, PxU(0, 8), PxU(12, 4)],
            2 => &[At, Xa, Xb, PxU(0, 8), PxU(14, 2)],
            // Book I pp. 903–905. In FP64 YMSK occupies bits 28 and 29.
            _ if self.columns() == 2 => &[At, Xa, Xb, PxU(4, 4), PxU(2, 2)],
            _ => &[At, Xa, Xb, PxU(4, 4), PxU(0, 4)],
        }
    }
}

pub(super) fn transfer(w: u32) -> Option<Recipe> {
    let (op, name, flags) = match w >> 16 & 31 {
        0 => (Move::From, "xxmfacc", STORE),
        1 => (Move::To, "xxmtacc", 0),
        3 => (Move::Zero, "xxsetaccz", 0),
        _ => return None,
    };
    Some(form(op.code(), P10, name, &[At], flags))
}

fn selector(w: u32) -> Ger {
    Ger((w >> 3) as u8)
}

pub(super) fn outer(w: u32, masked: bool) -> Option<Recipe> {
    let op = selector(w);
    let (ordinary, prefixed) = op.names()?;
    let mut flags = if op.accumulates() { ACC } else { 0 };
    if op.saturates() {
        flags |= SAT;
    }
    if op.floating_point() {
        flags |= FLOAT;
    }
    Some(form(
        op.code(masked),
        P10,
        if masked { prefixed } else { ordinary },
        op.fields(masked),
        flags,
    ))
}

pub(super) fn masked(code: u32) -> Option<Recipe> {
    if code & !0x7f8 != PREFIX {
        return None;
    }
    outer(code, true)
}

#[cfg(feature = "format")]
pub(crate) fn packed_xy(code: u32) -> bool {
    code & !0x7f8 == PREFIX && selector(code).rank() != 1
}

/// Construct an accumulator register by its architectural index, 0 to 7.
pub fn accumulator(n: u8) -> Result<Operand<'static>> {
    if n >= 8 {
        return Err(Error::Operand);
    }
    Ok(Reg(crate::ACC + u16::from(n)))
}

/// Return the VSR mask associated with the given accumulator index.
pub const fn associated(n: u8) -> Option<u64> {
    if n < 8 { Some(15 << (4 * n)) } else { None }
}

/// Convert any VSR write mask into the mask of accumulators it invalidates.
/// Scalar FPR writes share the low half of the same VSR register file.
pub const fn invalidated_by(vsr_written: u64) -> u8 {
    let mut result = 0;
    let mut n = 0;
    while n < 8 {
        if vsr_written & (15 << (4 * n)) != 0 {
            result |= 1 << n;
        }
        n += 1;
    }
    result
}

/// MMA instruction kind: accumulator move/init or outer-product GER.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    /// Accumulator move or zero initialization.
    Move(Move),
    /// Outer-product GER instruction.
    Ger(Ger),
}

/// Architectural dependencies and alias changes. Bit n denotes register n.
/// These are conservative register-level accesses, even for an all-zero
/// mask. Undefined aliases are distinct from destinations that receive data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Info {
    /// Specific MMA operation kind.
    pub operation: Operation,
    /// Target accumulator index (`0..=7`).
    pub accumulator: u8,
    /// Row/column/product masks for prefixed `pm*` forms.
    pub masks: Option<Masks>,
    /// Bitmask of read accumulators.
    pub acc_read: u8,
    /// Bitmask of written accumulators.
    pub acc_written: u8,
    /// Bitmask of invalidated/undefined accumulators.
    pub acc_undefined: u8,
    /// Bitmask of read VSRs (`vs0..vs63`).
    pub vsr_read: u64,
    /// Bitmask of written VSRs (`vs0..vs63`).
    pub vsr_written: u64,
    /// Bitmask of VSRs left undefined by accumulator writes.
    pub vsr_undefined: u64,
}

/// Inspect a decoded or assembled MMA instruction, including its implicit
/// accumulator transfers. Floating and saturation status use [super::effects].
pub fn info(i: &Instruction<'_>) -> Option<Info> {
    details(i, identified(i)?)
}

pub(super) fn details(i: &Instruction<'_>, d: Recipe) -> Option<Info> {
    if d.fields.first() != Some(&At) {
        return None;
    }
    let Reg(r) = i.operands[0] else {
        return None;
    };
    let n = u8::try_from(r.checked_sub(crate::ACC)?).ok()?;
    let group = associated(n)?;
    let bit = 1 << n;
    let mut info = Info {
        operation: Operation::Move(Move::Zero),
        accumulator: n,
        masks: None,
        acc_read: 0,
        acc_written: bit,
        acc_undefined: 0,
        vsr_read: 0,
        vsr_written: 0,
        vsr_undefined: group,
    };
    if d.code == Move::From.code() {
        info.operation = Operation::Move(Move::From);
        info.acc_read = bit;
        info.acc_written = 0;
        info.acc_undefined = bit;
        info.vsr_written = group;
        info.vsr_undefined = 0;
    } else if d.code == Move::To.code() {
        info.operation = Operation::Move(Move::To);
        info.vsr_read = group;
    } else if d.code != Move::Zero.code() {
        let op = selector(d.code);
        info.operation = Operation::Ger(op);
        let vs = |arg| match arg {
            Reg(r) if (VSR..VSR + 64).contains(&r) => Some(r - VSR),
            _ => None,
        };
        let a = vs(i.operands[1])?;
        let b = vs(i.operands[2])?;
        let pair = op.columns() == 2;
        if pair && a & 1 != 0 {
            return None;
        }
        info.vsr_read = ((if pair { 3 } else { 1 }) << a) | (1 << b);
        if info.vsr_read & group != 0 {
            return None;
        }
        if op.accumulates() {
            info.acc_read = bit;
        }
        if d.code >> 26 == 1 {
            let (Imm(x), Imm(y)) = (i.operands[3], i.operands[4]) else {
                return None;
            };
            let (x, y) = (u8::try_from(x).ok()?, u8::try_from(y).ok()?);
            let masks = if op.rank() == 1 {
                Masks {
                    x,
                    y,
                    products: None,
                }
            } else {
                Masks {
                    x: x >> 4,
                    y: x & 15,
                    products: Some(y),
                }
            };
            op.mask_operands(masks).ok()?;
            info.masks = Some(masks);
        }
    }
    Some(info)
}

/// Construct XXMFACC, XXMTACC or XXSETACCZ.
#[cfg(feature = "asm")]
pub fn move_acc(p: Profile, ip: u64, op: Move, acc: u8) -> Result<Instruction<'static>> {
    assemble(p, ip, Op::from_code(op.code())?, &[accumulator(acc)?])
}

/// Construct a GER. Supplying masks explicitly always selects the prefixed
/// form, even when every row, column and product is enabled.
#[cfg(feature = "asm")]
pub fn ger(
    p: Profile,
    ip: u64,
    op: Ger,
    acc: u8,
    xa: u8,
    xb: u8,
    masks: Option<Masks>,
) -> Result<Instruction<'static>> {
    let id = Op::from_code(op.code(masks.is_some()))?;
    let (t, a, b) = (accumulator(acc)?, vsr(xa)?, vsr(xb)?);
    if let Some(m) = masks {
        let [xy, last] = op.mask_operands(m)?;
        assemble(p, ip, id, &[t, a, b, xy, last])
    } else {
        assemble(p, ip, id, &[t, a, b])
    }
}
