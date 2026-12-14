//! A64 scalar integer forms, conditional comparisons and NZCV operations.
//! A form code is its word with operand and condition fields cleared.
use super::*;
use Operand::Signed;
use Shape::*;
use a64::gp;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Shape {
    Base,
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
/// A scalar integer, conditional comparison or NZCV form implemented by this module.
/// Use [`Form::code`] for its form ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Form {
    name: &'static str,
    feature: u64,
    code: u32,
    shape: Shape,
}

/// Checked ADD or SUB with an unshifted register or full immediate value.
/// This path shares the three-operand rules of [crate::select].
#[cfg(feature = "asm")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AddSub {
    /// ADD: add without setting flags.
    Add,
    /// ADDS: add and set NZCV.
    Adds,
    /// SUB: subtract without setting flags.
    Sub,
    /// SUBS: subtract and set NZCV.
    Subs,
}

#[cfg(feature = "asm")]
impl AddSub {
    /// An immediate must fit imm12, with an optional implicit LSL #12.
    /// Use [Form::assemble] for explicit shifts and extended registers.
    pub fn assemble(
        self,
        p: Profile,
        ip: u64,
        dst: Operand<'_>,
        lhs: Operand<'_>,
        rhs: Operand<'_>,
    ) -> Result<Instruction<'static>> {
        select::check(p, ip, &[dst, lhs, rhs], None)?;
        select::arithmetic(p, ip, self, dst, lhs, rhs)
    }
}

/// Explicit form IDs for discovery and typed construction. The pair
/// members distinguish 32- and 64-bit registers, including SP versus ZR.
const IDS: &[u32; 159] = &[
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
    // Address and immediate forms. Preserve the existing enumeration order.
    0x10000000, 0x90000000, 0x11000000, 0x31000000, 0x51000000, 0x71000000, 0x91000000, 0xb1000000,
    0xd1000000, 0xf1000000, 0x12000000, 0x32000000, 0x52000000, 0x72000000, 0x92000000, 0xb2000000,
    0xd2000000, 0xf2000000, 0x12800000, 0x52800000, 0x72800000, 0x92800000, 0xd2800000, 0xf2800000,
    0x13000000, 0x33000000, 0x53000000, 0x93400000, 0xb3400000, 0xd3400000, 0x13800000, 0x93c00000,
    // Logical and arithmetic shifted registers, variable shifts, carry and multiply.
    0x0a000000, 0x0a200000, 0x2a000000, 0x2a200000, 0x4a000000, 0x4a200000, 0x6a000000, 0x6a200000,
    0x8a000000, 0x8a200000, 0xaa000000, 0xaa200000, 0xca000000, 0xca200000, 0xea000000, 0xea200000,
    0x0b000000, 0x2b000000, 0x4b000000, 0x6b000000, 0x8b000000, 0xab000000, 0xcb000000, 0xeb000000,
    0x1ac00800, 0x1ac00c00, 0x1ac02000, 0x1ac02400, 0x1ac02800, 0x1ac02c00, 0x9ac00800, 0x9ac00c00,
    0x9ac02000, 0x9ac02400, 0x9ac02800, 0x9ac02c00, 0x1a000000, 0x3a000000, 0x5a000000, 0x7a000000,
    0x9a000000, 0xba000000, 0xda000000, 0xfa000000, 0x1b000000, 0x1b008000, 0x9b000000, 0x9b008000,
    // Exception immediates.
    0xd4000001, 0xd4000002, 0xd4000003, 0xd4200000, 0xd4400000,
];

// Shared by MOV selection and the preferred spelling of ORR immediate.
// An all-zero constant uses the unshifted form.
#[cfg(any(feature = "asm", feature = "format"))]
pub(super) fn wide_halfword(value: u64) -> Option<(u64, u64)> {
    // Bits 4 and 5 give the aligned shift (0, 16, 32 or 48).
    let shift = u64::from(value.trailing_zeros() & 0x30);
    let halfword = value >> shift;
    (halfword <= 0xffff).then_some((halfword, shift))
}

/// Enumerate forms implemented by this module. This is a subset of A64.
pub fn forms() -> impl Iterator<Item = Form> {
    IDS.iter().copied().filter_map(Form::from_code)
}

impl Form {
    /// Lowercase mnemonic of the form, for example `"csinc"`.
    pub const fn mnemonic(self) -> &'static str {
        self.name
    }
    /// Required bit in `Profile::options`, or zero for a baseline form. [`crate::FLAGM2`]
    /// also satisfies [`crate::FLAGM`].
    pub const fn options(self) -> u64 {
        self.feature
    }
    /// The form ID: the word with operand and condition fields cleared.
    pub const fn code(self) -> u32 {
        self.code
    }
    /// Whether the form takes a condition: the conditional select and conditional compare
    /// forms.
    pub const fn conditional(self) -> bool {
        matches!(self.shape, Select | Compare)
    }
    /// Resolve an exact form ID returned by [`Form::code`], or None.
    pub fn from_code(code: u32) -> Option<Self> {
        if let Some(form) = describe(code) {
            return (form.code == code).then_some(form);
        }
        // Keep the common integer selectors in the same place for
        // assembly, compact reads and full decoding.
        if !matches!(code >> 24 & 31, 0x0a | 0x0b | 0x10..=0x13 | 0x1a | 0x1b) {
            return None;
        }
        let head = a64::base::select(&A64, code).ok()??;
        if head.code() != code {
            return None;
        }
        Some(Self {
            name: head.kind().name(code),
            code,
            shape: Base,
            feature: 0,
        })
    }
    /// The form of a decoded or constructed A64 instruction, or None for other targets, modes
    /// and words.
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
    /// Use absolute targets for ADR/ADRP. Include explicit shift amounts,
    /// including zero, and supply logical mask values already expanded.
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
        if self.code == 0x9000_0000 {
            i.modifiers |= PAGE;
        }
        let word = self.word(&i, ip)?;
        let mut result = Instruction::new(p, ip, &[], 0, "");
        a64::base::select(&p, word)?
            .ok_or(Error::Invalid)?
            .fill(&mut result, word)?;
        if result.code != i.code || result.operands != i.operands || result.modifiers != i.modifiers
        {
            return Err(Error::Operand);
        }
        result.advance = 4;
        Ok(result)
    }
}

const MINMAX: [&str; 4] = ["smax", "umax", "smin", "umin"];
// Every test fixes bits of the top byte. The arms keep their order, and
// each lists the top bytes that its test can match, so a word meets only
// the tests of its own byte.
fn describe(w: u32) -> Option<Form> {
    let x = w >> 31 != 0;
    let (shape, mask, name, feature) = match w >> 24 {
        0x00 if w >> 16 == 0 => (Trap, 0xffff_0000, "udf", 0),
        0xd4 => {
            let mask = 0xffe0_001f;
            let name = match w & mask {
                0xd400_0001 => "svc",
                0xd400_0002 => "hvc",
                0xd400_0003 => "smc",
                0xd420_0000 => "brk",
                0xd440_0000 => "hlt",
                _ => return None,
            };
            (Trap, mask, name, 0)
        }
        0x5a | 0xda if w & 0x7fff_c000 == 0x5ac0_0000 => {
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
        }
        0x0b | 0x2b | 0x4b | 0x6b | 0x8b | 0xab | 0xcb | 0xeb if w & 0x1fe0_0000 == 0x0b20_0000 => {
            let name = ["add", "adds", "sub", "subs"][(w >> 29 & 3) as usize];
            (Extend, 0xffe0_0000, name, 0)
        }
        0x1a | 0x3a | 0x5a | 0x7a | 0x9a | 0xba | 0xda | 0xfa
            if w & 0x3fe0_0800 == 0x1a80_0000 || w & 0x3fe0_0410 == 0x3a40_0000 =>
        {
            let h = a64::base::conditional_data(w)?;
            return Some(Form {
                name: h.kind().name(w),
                feature: 0,
                shape: if h.kind() == a64::base::Kind::Select {
                    Select
                } else {
                    Compare
                },
                code: h.code(),
            });
        }
        0x9a | 0xda if w & 0xbfe0_e000 == 0x9a00_2000 => (
            Pointer,
            0xffe0_e000,
            if w >> 30 & 1 == 0 { "addpt" } else { "subpt" },
            CPA,
        ),
        0x9b if w & 0xffe0_0000 == 0x9b60_0000 => (
            PointerMul,
            0xffe0_8000,
            if w >> 15 & 1 == 0 { "maddpt" } else { "msubpt" },
            CPA,
        ),
        0x9b if w & 0xff60_0000 == 0x9b20_0000 => {
            let name =
                ["smaddl", "smsubl", "umaddl", "umsubl"][((w >> 22 & 2) | (w >> 15 & 1)) as usize];
            (Long, 0xffe0_8000, name, 0)
        }
        0x9b if w & 0xff60_8000 == 0x9b40_0000 => {
            // The parenthesized Ra bits in multiply-high are outside the
            // operands. Keep the existing canonical form ID for all values.
            return Some(Form {
                shape: High,
                code: w & 0xffe0_0000 | 0x7c00,
                name: if w >> 23 & 1 == 0 { "smulh" } else { "umulh" },
                feature: 0,
            });
        }
        0x1a | 0x9a if w & 0x7fe0_f000 == 0x1ac0_6000 => {
            (MinReg, 0xffe0_fc00, MINMAX[(w >> 10 & 3) as usize], CSSC)
        }
        0x11 | 0x91 if w & 0x7ff0_0000 == 0x11c0_0000 => {
            (MinImm, 0xfffc_0000, MINMAX[(w >> 18 & 3) as usize], CSSC)
        }
        0xba if w & 0xffe0_7c10 == 0xba00_0400 => (Rotate, 0xffe0_7c10, "rmif", FLAGM),
        0x3a if w & 0xffff_bc1f == 0x3a00_080d => (
            SetFlags,
            0xffff_fc1f,
            if w >> 14 & 1 == 0 { "setf8" } else { "setf16" },
            FLAGM,
        ),
        0xd5 => {
            // For these three PSTATE encodings CRm is Should-Be-Zero,
            // outside the opcode identity. It is not an immediate operand.
            const MASK: u32 = !0xf00;
            match w & MASK {
                0xd500_401f => (Invert, MASK, "cfinv", FLAGM),
                0xd500_403f => (ToArm, MASK, "xaflag", FLAGM2),
                0xd500_405f => (FromArm, MASK, "axflag", FLAGM2),
                _ => return None,
            }
        }
        _ => return None,
    };
    Some(Form {
        name,
        feature,
        shape,
        code: w & mask,
    })
}

// The common reader handles selects and comparisons before reaching
// this subset. Retain the form even when its execution needs a feature.
pub(super) fn brief(p: &Profile, w: u32) -> Result<Option<a64::base::Head>> {
    describe(w).map(|f| f.head(*p, w)).transpose()
}

pub(super) fn selected(w: u32) -> Form {
    describe(w).expect("validated integer form")
}

impl Form {
    fn head(self, p: Profile, w: u32) -> Result<a64::base::Head> {
        let modifiers = match self.shape {
            Extend if w >> 10 & 7 > 4 => return Err(Error::Invalid),
            High if w & 0x7c00 != 0x7c00 => INTEGER_SBO,
            Invert | ToArm | FromArm if w != self.code => SYSTEM_SBZ,
            Base | Select | Compare => unreachable!("common integer layout"),
            _ => 0,
        };
        let flow = if self.shape == Trap {
            Flow::Trap
        } else {
            Flow::Next
        };
        Ok(a64::base::Head::of(
            a64::base::Kind::Integer,
            self.code,
            modifiers,
            flow,
            modifiers == 0 && self.enabled(p),
        ))
    }

    pub(super) fn write_operands(self, w: u32, out: &mut [Operand<'_>; 5]) {
        let x = w >> 31 != 0;
        let (d, n, m) = (w & 31, w >> 5 & 31, w >> 16 & 31);
        let rd = Reg(gp(d, x, false));
        let rn = Reg(gp(n, x, false));
        let rm = Reg(gp(m, x, false));
        let ra = Reg(gp(w >> 10 & 31, true, false));
        let z = Operand::None;
        *out = match self.shape {
            Base | Select | Compare => unreachable!("common integer layout"),
            Trap => {
                let value = if self.code == 0 { w } else { w >> 5 };
                [Imm((value & 0xffff).into()), z, z, z, z]
            }
            Unary => [rd, rn, z, z, z],
            Extend => {
                let option = w >> 13 & 7;
                let shift = w >> 10 & 7;
                let flags = w >> 29 & 1 != 0;
                let dst = Reg(gp(d, x, !flags));
                let base = Reg(gp(n, x, true));
                let rhs = Reg(gp(m, x && option & 3 == 3, false));
                [dst, base, rhs, Imm(option.into()), Imm(shift.into())]
            }
            Pointer => [
                Reg(gp(d, true, true)),
                Reg(gp(n, true, true)),
                rm,
                Imm((w >> 10 & 7).into()),
                z,
            ],
            PointerMul => [rd, rn, rm, ra, z],
            Long => [
                rd,
                Reg(gp(n, false, false)),
                Reg(gp(m, false, false)),
                ra,
                z,
            ],
            High | MinReg => [rd, rn, rm, z, z],
            MinImm => {
                let value = w >> 10 & 255;
                let arg = if w >> 18 & 1 == 0 {
                    Signed(sign(value, 8))
                } else {
                    Imm(value.into())
                };
                [rd, rn, arg, z, z]
            }
            Rotate => [rn, Imm((w >> 15 & 63).into()), Imm(d.into()), z, z],
            SetFlags => [rn, z, z, z, z],
            Invert | ToArm | FromArm => [z; 5],
        };
    }

    pub(super) fn fill(self, i: &mut Instruction<'_>, w: u32) {
        i.mnemonic = self.name;
        self.write_operands(w, &mut i.operands);
        let (reads, writes) = match self.shape {
            Base | Select | Compare => unreachable!("common integer layout"),
            Trap => (0, 0),
            Unary | MinImm => (2, 1),
            Extend => {
                if w >> 29 & 1 != 0 {
                    i.effects.written = NZCV;
                }
                (6, 1)
            }
            Pointer | High | MinReg => (6, 1),
            PointerMul | Long => (14, 1),
            Rotate => {
                i.effects.written = w & 31;
                (1, 0)
            }
            SetFlags => {
                i.effects.written = NF | ZF | VF;
                (1, 0)
            }
            Invert | ToArm | FromArm => {
                let (read, write, clear) = match self.shape {
                    Invert => (CF, CF, 0),
                    ToArm => (ZF | CF, NZCV, 0),
                    _ => (ZF | CF | VF, ZF | CF, NF | VF),
                };
                i.effects.read = read;
                i.effects.written = write;
                i.effects.cleared = clear;
                (0, 0)
            }
        };
        i.effects.reads = reads;
        i.effects.writes = writes;
    }

    #[cfg(feature = "encode")]
    pub(super) fn word(self, i: &Instruction<'_>, ip: u64) -> Result<u32> {
        if i.modifiers & (SYSTEM_SBZ | INTEGER_SBO) != 0 {
            return Err(Error::Operand);
        }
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
            Base => return a64::encode_integer(i, ip),
            Trap => field(a, 65535)? << if self.code == 0 { 0 } else { 5 },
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
