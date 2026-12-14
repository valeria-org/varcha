//! A64 branch operands, including HBC and the register and immediate
//! comparisons of FEAT_CMPBR. All direct destinations are absolute addresses.
use super::*;

/// An A64 branch form: B, BL, B.cond, BC.cond, CBZ, CBNZ, TBZ, TBNZ, BR, BLR, RET and the
/// FEAT_CMPBR compare-and-branch forms. The value is the form ID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Form(u32);

/// Checked test-bit branch with an absolute destination.
#[cfg(feature = "asm")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TestBit {
    /// TBZ: branch if the selected bit is zero.
    Tbz,
    /// TBNZ: branch if the selected bit is not zero.
    Tbnz,
}

#[cfg(feature = "asm")]
impl TestBit {
    /// A low bit of Xn selects the corresponding Wn, as in [crate::select].
    pub fn assemble(
        self,
        p: Profile,
        ip: u64,
        reg: Operand<'_>,
        bit: u64,
        target: u64,
    ) -> Result<Instruction<'static>> {
        select::check(p, ip, &[reg], None)?;
        select::test_bit(p, ip, self, reg, bit, To(target), None)
    }
}

const BASE: [u32; 15] = [
    0x1400_0000,
    0x9400_0000,
    0x5400_0000,
    0x5400_0010,
    0x3400_0000,
    0xb400_0000,
    0x3500_0000,
    0xb500_0000,
    0x3600_0000,
    0xb600_0000,
    0x3700_0000,
    0xb700_0000,
    0xd61f_0000,
    0xd63f_0000,
    0xd65f_0000,
];
const SHAPES: [u32; 6] = [
    0x7400_0000,
    0xf400_0000,
    0x7400_8000,
    0x7400_c000,
    0x7500_0000,
    0xf500_0000,
];
const ORDERS: [u32; 6] = [0, 1, 2, 3, 6, 7];
/// Enumerate the base branch forms and the 36 FEAT_CMPBR forms. Catalog positions are
/// local to the build; use [`Form::code`] for identity.
pub fn forms() -> impl Iterator<Item = Form> {
    BASE.into_iter().map(Form).chain(
        SHAPES
            .into_iter()
            .flat_map(|base| ORDERS.into_iter().map(move |o| Form(base | o << 21))),
    )
}

fn cmp(w: u32) -> Option<Form> {
    if w & 0x7e00_0000 != 0x7400_0000 || matches!(w >> 21 & 7, 4 | 5) {
        return Option::None;
    }
    let mask = if w >> 24 & 1 != 0 {
        0xffe0_4000
    } else {
        0xffe0_c000
    };
    let op = w & mask;
    SHAPES.contains(&(op & !0xe0_0000)).then_some(Form(op))
}

impl Form {
    /// Resolve an exact form ID returned by [`Form::code`], or None.
    pub fn from_code(code: u32) -> Option<Self> {
        if BASE.contains(&code) {
            return Some(Self(code));
        }
        cmp(code).filter(|f| f.0 == code)
    }
    /// The form of a decoded or constructed A64 instruction, or None for other targets, modes
    /// and words.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        if i.profile.target != Target::Arm || i.profile.mode != 64 {
            return Option::None;
        }
        Self::from_code(i.code)
    }
    /// The form ID: the fixed encoding bits with operand and condition fields cleared.
    pub const fn code(self) -> u32 {
        self.0
    }
    /// Required bit in `Profile::options`: [`crate::HBC`] for BC.cond, [`crate::CMPBR`] for
    /// the compare-and-branch forms, otherwise zero.
    pub const fn options(self) -> u64 {
        if self.0 == 0x5400_0010 {
            HBC
        } else if self.0 & 0x7e00_0000 == 0x7400_0000 {
            CMPBR
        } else {
            0
        }
    }
    /// Whether the form takes a four-bit condition: B.cond and BC.cond.
    pub const fn uses_condition(self) -> bool {
        matches!(self.0, 0x5400_0000 | 0x5400_0010)
    }
    /// Width of the values compared by the CMPBR instructions.
    pub const fn compare_bits(self) -> Option<u8> {
        if self.options() != CMPBR {
            return Option::None;
        }
        Some(if self.0 >> 31 != 0 {
            64
        } else if self.0 & 0x8000 == 0 {
            32
        } else if self.0 & 0x4000 == 0 {
            8
        } else {
            16
        })
    }
    /// Lowercase mnemonic, for example `"cbz"` or `"cbhge"`. B.cond is spelled `"b"` and
    /// BC.cond `"bc"`; the condition is separate.
    pub const fn mnemonic(self) -> &'static str {
        match self.0 {
            0x1400_0000 | 0x5400_0000 => "b",
            0x9400_0000 => "bl",
            0x5400_0010 => "bc",
            0x3400_0000 | 0xb400_0000 => "cbz",
            0x3500_0000 | 0xb500_0000 => "cbnz",
            0x3600_0000 | 0xb600_0000 => "tbz",
            0x3700_0000 | 0xb700_0000 => "tbnz",
            0xd61f_0000 => "br",
            0xd63f_0000 => "blr",
            0xd65f_0000 => "ret",
            _ => {
                let names = if self.0 & 0x0100_0000 != 0 {
                    ["cbgt", "cblt", "cbhi", "cblo", "", "", "cbeq", "cbne"]
                } else if self.0 & 0xc000 == 0xc000 {
                    ["cbhgt", "cbhge", "cbhhi", "cbhhs", "", "", "cbheq", "cbhne"]
                } else if self.0 & 0xc000 == 0x8000 {
                    ["cbbgt", "cbbge", "cbbhi", "cbbhs", "", "", "cbbeq", "cbbne"]
                } else {
                    ["cbgt", "cbge", "cbhi", "cbhs", "", "", "cbeq", "cbne"]
                };
                names[(self.0 >> 21 & 7) as usize]
            }
        }
    }

    /// Build a checked form. Supply a four-bit condition only for B.cond
    /// and BC.cond. X registers have IDs 32 through 63.
    #[cfg(feature = "asm")]
    pub fn assemble(
        self,
        p: Profile,
        ip: u64,
        args: &[Operand<'_>],
        cc: Option<u8>,
    ) -> Result<Instruction<'static>> {
        validate(p, ip)?;
        if p.mode != 64 || self.options() & !p.options != 0 {
            return Err(Error::Profile);
        }
        if self.uses_condition() != cc.is_some()
            || cc.is_some_and(|c| c >= 16)
            || args.len() > 3
            || args.contains(&Operand::None)
        {
            return Err(Error::Operand);
        }
        let mut i = Instruction::new(p, ip, &[], self.0, self.mnemonic());
        i.operands[..args.len()].copy_from_slice(args);
        if let Some(c) = cc {
            pred(&mut i, c.into());
        }
        let w = a64::encode(&i, ip)?;
        let mut out = Instruction::new(p, ip, &[], 0, "");
        a64::decode(&mut out, w)?;
        if out.code != self.0 || out.operands != i.operands || condition(&out) != cc {
            return Err(Error::Operand);
        }
        out.advance = 4;
        Ok(out)
    }

    /// An editable example at IP zero with the required option enabled.
    #[cfg(feature = "asm")]
    pub fn example(self) -> Result<Instruction<'static>> {
        let w = self.0
            | match self.0 {
                0xd61f_0000 | 0xd63f_0000 | 0xd65f_0000 => 30 << 5,
                _ if self.options() == CMPBR => 2 << 16 | 1,
                _ => 0,
            };
        let mut i = Instruction::new(A64.with_options(self.options()), 0, &[], 0, "");
        a64::decode(&mut i, w)?;
        i.advance = 4;
        Ok(i)
    }
}

/// Assemble a comparison by spelling. The data width comes from the
/// register class and the optional B or H on a register comparison.
/// Use `Signed(-1)` for the bottom boundary of CBLE and CBLS aliases.
#[cfg(feature = "asm")]
pub fn compare(
    p: Profile,
    ip: u64,
    name: &str,
    lhs: u16,
    rhs: Operand<'_>,
    target: u64,
) -> Result<Instruction<'static>> {
    let reg = if lhs <= 31 {
        0x7400_0000
    } else if lhs <= 63 {
        0xf400_0000
    } else {
        return Err(Error::Operand);
    };
    let mut args = [Reg(lhs), rhs, To(target)];
    let (base, cc) = if matches!(rhs, Reg(_)) {
        let (base, suffix) = match name.len() {
            4 if name.get(..2).is_some_and(|s| s.eq_ignore_ascii_case("cb")) => (reg, &name[2..]),
            5 if name.get(..3).is_some_and(|s| s.eq_ignore_ascii_case("cbb")) => {
                (0x7400_8000, &name[3..])
            }
            5 if name.get(..3).is_some_and(|s| s.eq_ignore_ascii_case("cbh")) => {
                (0x7400_c000, &name[3..])
            }
            _ => return Err(Error::Unsupported),
        };
        let n = ["gt", "ge", "hi", "hs", "eq", "ne", "lt", "le", "lo", "ls"]
            .iter()
            .position(|s| s.eq_ignore_ascii_case(suffix))
            .ok_or(Error::Unsupported)?;
        if n >= 6 {
            args.swap(0, 1);
        }
        (base, if n >= 6 { (n - 6) as u32 } else { ORDERS[n] })
    } else {
        let n = [
            "cbgt", "cblt", "cbhi", "cblo", "cbeq", "cbne", "cbge", "cble", "cbhs", "cbls",
        ]
        .iter()
        .position(|s| s.eq_ignore_ascii_case(name))
        .ok_or(Error::Unsupported)?;
        let v = match rhs {
            Imm(v) => i64::try_from(v).map_err(|_| Error::Range)?,
            Operand::Signed(v) => v,
            _ => return Err(Error::Operand),
        };
        let k = match n {
            6 | 8 => v.checked_sub(1),
            7 | 9 => v.checked_add(1),
            _ => Some(v),
        }
        .filter(|v| (0..=63).contains(v))
        .ok_or(Error::Range)?;
        args[1] = Imm(k as u64);
        (
            reg | 1 << 24,
            if n >= 6 { (n - 6) as u32 } else { ORDERS[n] },
        )
    };
    Form(base | cc << 21).assemble(p, ip, &args, Option::None)
}

/// The form ID, flow and availability of [decode], without operands.
pub(super) fn brief(p: &Profile, w: u32) -> Result<a64::base::Head> {
    let form = cmp(w).ok_or(Error::Invalid)?;
    let available = p.options & CMPBR != 0;
    Ok(a64::base::Head::extended(form.0, 0, available).with_flow(Flow::Conditional))
}

pub(super) fn decode(i: &mut Instruction<'_>, w: u32) -> Result<()> {
    let form = cmp(w).ok_or(Error::Invalid)?;
    let x = w >> 31 != 0;
    let lhs = Reg(a64::gp(w & 31, x, false));
    let immediate = w >> 24 & 1 != 0;
    let rhs = if immediate {
        Imm(u64::from(w >> 15 & 63))
    } else {
        Reg(a64::gp(w >> 16 & 31, x, false))
    };
    let target = To(i.ip.wrapping_add_signed(sign(w >> 5, 9) * 4));
    set(
        i,
        form.0,
        form.mnemonic(),
        &[lhs, rhs, target],
        if immediate { 1 } else { 3 },
        0,
    );
    i.flow = Flow::Conditional;
    i.available = i.profile.options & CMPBR != 0;
    Ok(())
}

#[cfg(feature = "encode")]
pub(super) fn encode(i: &Instruction<'_>, ip: u64) -> Result<u32> {
    let f = Form::of(i).ok_or(Error::Operand)?;
    if !i.available || i.profile.options & f.options() == 0 {
        return Err(Error::Profile);
    }
    let [a, b, c, ..] = i.operands;
    let rhs = if i.code >> 24 & 1 != 0 {
        let v = imm(b)?;
        if v > 63 {
            return Err(Error::Range);
        }
        v << 15
    } else {
        r(b)? << 16
    };
    let off = offset(to(c)?.wrapping_sub(ip) as i64, 2, 9)?;
    Ok(i.code | rhs | off << 5 | r(a)?)
}
