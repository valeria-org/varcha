//! A64 scalar integer forms, conditional comparisons and NZCV operations.
//! A form code is its word with operand and condition fields cleared.
use super::*;
use Operand::Signed;
use Shape::*;
use a64::gp;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Shape {
    Trap,
    Unary,
    Extend,
    Select,
    Compare,
    Long,
    Pointer,
    PointerMul,
    High,
    MinReg,
    MinImm,
    Rotate,
    SetFlags,
    Invert,
    ToArm,
    FromArm,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Form {
    name: &'static str,
    feature: u64,
    code: u32,
    shape: Shape,
}

/// Handwritten form IDs for discovery and typed construction. The pair
/// members distinguish 32- and 64-bit registers, including SP versus ZR.
const IDS: &[u32; 74] = &[
    0, // UDF
    0x5ac00000, 0x5ac00400, 0x5ac00800, 0x5ac01000, 0x5ac01400, 0x5ac01800, 0x5ac01c00, 0x5ac02000,
    0xdac00000, 0xdac00400, 0xdac00800, 0xdac00c00, 0xdac01000, 0xdac01400, 0xdac01800, 0xdac01c00,
    0xdac02000, 0x0b200000, 0x2b200000, 0x4b200000, 0x6b200000, 0x8b200000, 0xab200000, 0xcb200000,
    0xeb200000, 0x1a800000, 0x1a800400, 0x5a800000, 0x5a800400, 0x9a800000, 0x9a800400, 0xda800000,
    0xda800400, 0x3a400000, 0x3a400800, 0x7a400000, 0x7a400800, 0xba400000, 0xba400800, 0xfa400000,
    0xfa400800, 0x9b200000, 0x9b208000, 0x9ba00000, 0x9ba08000, 0x9b407c00, 0x9bc07c00, 0x1ac06000,
    0x1ac06400, 0x1ac06800, 0x1ac06c00, 0x9ac06000, 0x9ac06400, 0x9ac06800, 0x9ac06c00, 0x11c00000,
    0x11c40000, 0x11c80000, 0x11cc0000, 0x91c00000, 0x91c40000, 0x91c80000, 0x91cc0000, 0xba000400,
    0x3a00080d, 0x3a00480d, 0xd500401f, 0xd500403f, 0xd500405f, 0x9a002000, 0xda002000, 0x9b600000,
    0x9b608000,
];

/// Enumerate forms implemented by this module. This is a subset of A64.
pub fn forms() -> impl Iterator<Item = Form> {
    IDS.iter().copied().filter_map(Form::from_code)
}

impl Form {
    pub const fn name(self) -> &'static str {
        self.name
    }
    pub const fn feature(self) -> u64 {
        self.feature
    }
    pub const fn code(self) -> u32 {
        self.code
    }
    pub const fn conditional(self) -> bool {
        matches!(self.shape, Select | Compare)
    }
    pub fn from_code(code: u32) -> Option<Self> {
        describe(code).filter(|f| f.code == code)
    }
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        if i.profile.target != Target::Arm || i.profile.mode != 64 {
            return None;
        }
        Self::from_code(i.code)
    }
    fn enabled(self, p: Profile) -> bool {
        self.feature == 0
            || p.options & self.feature != 0
            || self.feature == FLAGM && p.options & FLAGM2 != 0
    }

    /// Build a checked instruction without inventing a source location.
    /// The condition is required for select and compare forms only.
    #[cfg(feature = "asm")]
    pub fn assemble(
        self,
        p: Profile,
        ip: u64,
        args: &[Operand<'_>],
        cond: Option<u8>,
    ) -> Result<Instruction<'static>> {
        validate(p, ip)?;
        if p.mode != 64 || !self.enabled(p) {
            return Err(Error::Profile);
        }
        if self.conditional() != cond.is_some()
            || cond.is_some_and(|c| c > 15)
            || args.len() > 5
            || args.contains(&Operand::None)
        {
            return Err(Error::Operand);
        }
        let mut i = Instruction::new(p, ip, &[], self.code, self.name);
        i.operands[..args.len()].copy_from_slice(args);
        if let Some(c) = cond {
            pred(&mut i, u32::from(c))
        }
        let word = self.word(&i)?;
        let mut result = Instruction::new(p, ip, &[], 0, "");
        self.apply(&mut result, word)?;
        if result.operands != i.operands || result.modifiers != i.modifiers {
            return Err(Error::Operand);
        }
        result.advance = 4;
        Ok(result)
    }
}

const MINMAX: [&str; 4] = ["smax", "umax", "smin", "umin"];
fn describe(w: u32) -> Option<Form> {
    let x = w >> 31 != 0;
    let (shape, mask, name, feature) = if w >> 16 == 0 {
        (Trap, 0xffff_0000, "udf", 0)
    } else if w & 0x7fff_c000 == 0x5ac0_0000 {
        let n = (w >> 10 & 15) as usize;
        let name = match n {
            0 => "rbit",
            1 => "rev16",
            2 if x => "rev32",
            2 => "rev",
            3 if x => "rev",
            4 => "clz",
            5 => "cls",
            6 => "ctz",
            7 => "cnt",
            8 => "abs",
            _ => return None,
        };
        (Unary, 0xffff_fc00, name, if n >= 6 { CSSC } else { 0 })
    } else if w & 0x1fe0_0000 == 0x0b20_0000 {
        let name = ["add", "adds", "sub", "subs"][(w >> 29 & 3) as usize];
        (Extend, 0xffe0_0000, name, 0)
    } else if w & 0x3fe0_0800 == 0x1a80_0000 {
        let name = ["csel", "csinc", "csinv", "csneg"][((w >> 29 & 2) | (w >> 10 & 1)) as usize];
        (Select, 0xffe0_0c00, name, 0)
    } else if w & 0x3fe0_0410 == 0x3a40_0000 {
        (
            Compare,
            0xffe0_0c10,
            if w >> 30 & 1 == 0 { "ccmn" } else { "ccmp" },
            0,
        )
    } else if w & 0xbfe0_e000 == 0x9a00_2000 {
        (
            Pointer,
            0xffe0_e000,
            if w >> 30 & 1 == 0 { "addpt" } else { "subpt" },
            CPA,
        )
    } else if w & 0xffe0_0000 == 0x9b60_0000 {
        (
            PointerMul,
            0xffe0_8000,
            if w >> 15 & 1 == 0 { "maddpt" } else { "msubpt" },
            CPA,
        )
    } else if w & 0xff60_0000 == 0x9b20_0000 {
        let name =
            ["smaddl", "smsubl", "umaddl", "umsubl"][((w >> 22 & 2) | (w >> 15 & 1)) as usize];
        (Long, 0xffe0_8000, name, 0)
    } else if w & 0xff60_fc00 == 0x9b40_7c00 {
        (
            High,
            0xffe0_fc00,
            if w >> 23 & 1 == 0 { "smulh" } else { "umulh" },
            0,
        )
    } else if w & 0x7fe0_f000 == 0x1ac0_6000 {
        (MinReg, 0xffe0_fc00, MINMAX[(w >> 10 & 3) as usize], CSSC)
    } else if w & 0x7ff0_0000 == 0x11c0_0000 {
        (MinImm, 0xfffc_0000, MINMAX[(w >> 18 & 3) as usize], CSSC)
    } else if w & 0xffe0_7c10 == 0xba00_0400 {
        (Rotate, 0xffe0_7c10, "rmif", FLAGM)
    } else if w & 0xffff_bc1f == 0x3a00_080d {
        (
            SetFlags,
            0xffff_fc1f,
            if w >> 14 & 1 == 0 { "setf8" } else { "setf16" },
            FLAGM,
        )
    } else {
        match w {
            0xd500_401f => (Invert, u32::MAX, "cfinv", FLAGM),
            0xd500_403f => (ToArm, u32::MAX, "xaflag", FLAGM2),
            0xd500_405f => (FromArm, u32::MAX, "axflag", FLAGM2),
            _ => return None,
        }
    };
    Some(Form {
        name,
        feature,
        shape,
        code: w & mask,
    })
}

pub(super) fn decode(i: &mut Instruction<'_>, w: u32) -> Option<Result<()>> {
    describe(w).map(|f| f.apply(i, w))
}

impl Form {
    fn apply(self, i: &mut Instruction<'_>, w: u32) -> Result<()> {
        let x = w >> 31 != 0;
        let (d, n, m) = (w & 31, w >> 5 & 31, w >> 16 & 31);
        let rd = Reg(gp(d, x, false));
        let rn = Reg(gp(n, x, false));
        let rm = Reg(gp(m, x, false));
        let cond = w >> 12 & 15;
        let (id, name) = (self.code, self.name);
        i.available = self.enabled(i.profile);
        match self.shape {
            Trap => {
                set(i, id, name, &[Imm((w & 0xffff).into())], 0, 0);
                i.flow = Flow::Trap;
            }
            Unary => set(i, id, name, &[rd, rn], 2, 1),
            Extend => {
                let option = w >> 13 & 7;
                let shift = w >> 10 & 7;
                if shift > 4 {
                    return Err(Error::Invalid);
                }
                let flags = w >> 29 & 1 != 0;
                let dst = Reg(gp(d, x, !flags));
                let base = Reg(gp(n, x, true));
                let rhs = Reg(gp(m, x && option & 3 == 3, false));
                set(
                    i,
                    id,
                    name,
                    &[dst, base, rhs, Imm(option.into()), Imm(shift.into())],
                    6,
                    1,
                );
                if flags {
                    i.effects.written = NZCV;
                }
            }
            Select => {
                set(
                    i,
                    id,
                    name,
                    &[rd, rn, rm],
                    if cond >= 14 { 2 } else { 6 },
                    1,
                );
                pred(i, cond);
            }
            Compare => {
                let immediate = w & 0x800 != 0;
                let rhs = if immediate { Imm(m.into()) } else { rm };
                set(
                    i,
                    id,
                    name,
                    &[rn, rhs, Imm(d.into())],
                    if immediate { 1 } else { 3 },
                    0,
                );
                pred(i, cond);
                i.effects.written = NZCV;
            }
            Pointer => set(
                i,
                id,
                name,
                &[
                    Reg(gp(d, true, true)),
                    Reg(gp(n, true, true)),
                    rm,
                    Imm((w >> 10 & 7).into()),
                ],
                6,
                1,
            ),
            PointerMul => set(
                i,
                id,
                name,
                &[rd, rn, rm, Reg(gp(w >> 10 & 31, true, false))],
                14,
                1,
            ),
            Long => set(
                i,
                id,
                name,
                &[
                    rd,
                    Reg(gp(n, false, false)),
                    Reg(gp(m, false, false)),
                    Reg(gp(w >> 10 & 31, true, false)),
                ],
                14,
                1,
            ),
            High | MinReg => set(i, id, name, &[rd, rn, rm], 6, 1),
            MinImm => {
                let value = w >> 10 & 255;
                let arg = if w >> 18 & 1 == 0 {
                    Signed(sign(value, 8))
                } else {
                    Imm(value.into())
                };
                set(i, id, name, &[rd, rn, arg], 2, 1)
            }
            Rotate => {
                set(
                    i,
                    id,
                    name,
                    &[rn, Imm((w >> 15 & 63).into()), Imm(d.into())],
                    1,
                    0,
                );
                i.effects.written = d;
            }
            SetFlags => {
                set(i, id, name, &[rn], 1, 0);
                i.effects.written = N | Z | V;
            }
            Invert | ToArm | FromArm => {
                set(i, id, name, &[], 0, 0);
                let (read, write, clear) = match self.shape {
                    Invert => (C, C, 0),
                    ToArm => (Z | C, NZCV, 0),
                    _ => (Z | C | V, Z | C, N | V),
                };
                i.effects.read = read;
                i.effects.written = write;
                i.effects.cleared = clear;
            }
        }
        Ok(())
    }

    #[cfg(feature = "encode")]
    pub(super) fn word(self, i: &Instruction<'_>) -> Result<u32> {
        if !self.enabled(i.profile) || !i.available {
            return Err(Error::Profile);
        }
        let [a, b, c, d, e] = i.operands;
        let field =
            |op, bound| imm(op).and_then(|v| if v <= bound { Ok(v) } else { Err(Error::Range) });
        let cond = || {
            condition(i)
                .map(|c| u32::from(c) << 12)
                .ok_or(Error::Operand)
        };
        let bits = match self.shape {
            Trap => field(a, 65535)?,
            Unary => r(a)? | r(b)? << 5,
            Extend => r(a)? | r(b)? << 5 | r(c)? << 16 | field(d, 7)? << 13 | field(e, 4)? << 10,
            Select => r(a)? | r(b)? << 5 | r(c)? << 16 | cond()?,
            Compare => {
                let rhs = if self.code & 0x800 == 0 {
                    r(b)?
                } else {
                    field(b, 31)?
                };
                r(a)? << 5 | rhs << 16 | field(c, 15)? | cond()?
            }
            Pointer => r(a)? | r(b)? << 5 | r(c)? << 16 | field(d, 7)? << 10,
            Long | PointerMul => r(a)? | r(b)? << 5 | r(c)? << 16 | r(d)? << 10,
            High | MinReg => r(a)? | r(b)? << 5 | r(c)? << 16,
            MinImm => {
                let arg = if self.code >> 18 & 1 == 0 {
                    let Signed(v) = c else {
                        return Err(Error::Operand);
                    };
                    i8::try_from(v).map_err(|_| Error::Range)? as u8 as u32
                } else {
                    field(c, 255)?
                };
                r(a)? | r(b)? << 5 | arg << 10
            }
            Rotate => r(a)? << 5 | field(b, 63)? << 15 | field(c, 15)?,
            SetFlags => r(a)? << 5,
            Invert | ToArm | FromArm => 0,
        };
        Ok(self.code | bits)
    }
}
