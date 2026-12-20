//! Two-byte Thumb instructions and Armv8.0-M Baseline profile restrictions.
//! See THUMB16.md for spellings that also have a wide encoding.
use super::*;

/// In Profile::extensions_1, select Armv8.0-M without the Main Extension.
/// Requires M_PROFILE. The optional Security Extension remains independent.
pub const BASELINE: u64 = 1 << 4;
pub(crate) fn baseline(p: Profile) -> bool {
    p.extensions_1 & BASELINE != 0
}

/// DDI0553B.v, C2.4. Allow the 33 wide diagrams common to implementations
/// without the Main Extension. The normal decoder then checks the selector,
/// operands, optional extensions and reserved fields within each family.
pub(crate) fn baseline_wide(w: u32) -> bool {
    matches!(w & 0xf800_d000, 0xf000_9000 | 0xf000_d000) // B T4 and BL
        || matches!(w & 0xfbf0_8000, 0xf240_0000 | 0xf2c0_0000) // MOVW, MOVT
        || matches!(w & 0xfff0_f0f0, 0xfb90_f0f0 | 0xfbb0_f0f0) // SDIV, UDIV
        || w & 0xfff0_f000 == 0xf7f0_a000 // UDF
        || w & 0xffff_f000 == 0xf3ef_8000 // MRS
        || w & 0xfff0_ff00 == 0xf380_8800 // MSR with mask 10
        || w == 0xe97f_e97f // SG
        || matches!(w, 0xf3bf_8f2f | 0xf3bf_8f40..=0xf3bf_8f6f) // CLREX and barriers
        || w & 0xffe0_0000 == 0xe840_0000 // LDREX, STREX and TT
        || w & 0xffe0_0000 == 0xe8c0_0000
            && matches!(w >> 4 & 15, 4 | 5 | 8..=10 | 12..=14) // non-pair exclusives and ordered transfers
}

/// The same form code can have several assembler spellings. In particular
/// LslImm with two registers and no immediate is MOVS, outside IT only.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u16)]
pub enum Op {
    /// 16-bit Thumb `LslImm` form.
    LslImm = 0,
    /// 16-bit Thumb `LsrImm` form.
    LsrImm = 0x0800,
    /// 16-bit Thumb `AsrImm` form.
    AsrImm = 0x1000,
    /// 16-bit Thumb `AddLow` form.
    AddLow = 0x1800,
    /// 16-bit Thumb `SubLow` form.
    SubLow = 0x1a00,
    /// 16-bit Thumb `AddImm3` form.
    AddImm3 = 0x1c00,
    /// 16-bit Thumb `SubImm3` form.
    SubImm3 = 0x1e00,
    /// 16-bit Thumb `MovImm` form.
    MovImm = 0x2000,
    /// 16-bit Thumb `CmpImm` form.
    CmpImm = 0x2800,
    /// 16-bit Thumb `AddImm8` form.
    AddImm8 = 0x3000,
    /// 16-bit Thumb `SubImm8` form.
    SubImm8 = 0x3800,
    /// 16-bit Thumb `And` form.
    And = 0x4000,
    /// 16-bit Thumb `Eor` form.
    Eor = 0x4040,
    /// 16-bit Thumb `LslReg` form.
    LslReg = 0x4080,
    /// 16-bit Thumb `LsrReg` form.
    LsrReg = 0x40c0,
    /// 16-bit Thumb `AsrReg` form.
    AsrReg = 0x4100,
    /// 16-bit Thumb `Adc` form.
    Adc = 0x4140,
    /// 16-bit Thumb `Sbc` form.
    Sbc = 0x4180,
    /// 16-bit Thumb `Ror` form.
    Ror = 0x41c0,
    /// 16-bit Thumb `Tst` form.
    Tst = 0x4200,
    /// 16-bit Thumb `Rsb` form.
    Rsb = 0x4240,
    /// 16-bit Thumb `CmpLow` form.
    CmpLow = 0x4280,
    /// 16-bit Thumb `Cmn` form.
    Cmn = 0x42c0,
    /// 16-bit Thumb `Orr` form.
    Orr = 0x4300,
    /// 16-bit Thumb `Mul` form.
    Mul = 0x4340,
    /// 16-bit Thumb `Bic` form.
    Bic = 0x4380,
    /// 16-bit Thumb `Mvn` form.
    Mvn = 0x43c0,
    /// 16-bit Thumb `AddReg` form.
    AddReg = 0x4400,
    /// 16-bit Thumb `CmpHigh` form.
    CmpHigh = 0x4500,
    /// 16-bit Thumb `MovReg` form.
    MovReg = 0x4600,
    /// 16-bit Thumb `Bx` form.
    Bx = 0x4700,
    /// 16-bit Thumb `Bxns` form.
    Bxns = 0x4704,
    /// 16-bit Thumb `Blx` form.
    Blx = 0x4780,
    /// 16-bit Thumb `Blxns` form.
    Blxns = 0x4784,
    /// 16-bit Thumb `LdrLiteral` form.
    LdrLiteral = 0x4800,
    /// 16-bit Thumb `StrReg` form.
    StrReg = 0x5000,
    /// 16-bit Thumb `StrhReg` form.
    StrhReg = 0x5200,
    /// 16-bit Thumb `StrbReg` form.
    StrbReg = 0x5400,
    /// 16-bit Thumb `LdrsbReg` form.
    LdrsbReg = 0x5600,
    /// 16-bit Thumb `LdrReg` form.
    LdrReg = 0x5800,
    /// 16-bit Thumb `LdrhReg` form.
    LdrhReg = 0x5a00,
    /// 16-bit Thumb `LdrbReg` form.
    LdrbReg = 0x5c00,
    /// 16-bit Thumb `LdrshReg` form.
    LdrshReg = 0x5e00,
    /// 16-bit Thumb `Str` form.
    Str = 0x6000,
    /// 16-bit Thumb `Ldr` form.
    Ldr = 0x6800,
    /// 16-bit Thumb `Strb` form.
    Strb = 0x7000,
    /// 16-bit Thumb `Ldrb` form.
    Ldrb = 0x7800,
    /// 16-bit Thumb `Strh` form.
    Strh = 0x8000,
    /// 16-bit Thumb `Ldrh` form.
    Ldrh = 0x8800,
    /// 16-bit Thumb `StrSp` form.
    StrSp = 0x9000,
    /// 16-bit Thumb `LdrSp` form.
    LdrSp = 0x9800,
    /// 16-bit Thumb `Adr` form.
    Adr = 0xa000,
    /// 16-bit Thumb `AddSpImm` form.
    AddSpImm = 0xa800,
    /// 16-bit Thumb `AddSp` form.
    AddSp = 0xb000,
    /// 16-bit Thumb `SubSp` form.
    SubSp = 0xb080,
    /// 16-bit Thumb `Cbz` form.
    Cbz = 0xb100,
    /// 16-bit Thumb `Sxth` form.
    Sxth = 0xb200,
    /// 16-bit Thumb `Sxtb` form.
    Sxtb = 0xb240,
    /// 16-bit Thumb `Uxth` form.
    Uxth = 0xb280,
    /// 16-bit Thumb `Uxtb` form.
    Uxtb = 0xb2c0,
    /// 16-bit Thumb `Push` form.
    Push = 0xb400,
    /// 16-bit Thumb `Setpan` form.
    Setpan = 0xb610,
    /// 16-bit Thumb `Setend` form.
    Setend = 0xb650,
    /// 16-bit Thumb `Cpsie` form.
    Cpsie = 0xb660,
    /// 16-bit Thumb `Cpsid` form.
    Cpsid = 0xb670,
    /// 16-bit Thumb `Cbnz` form.
    Cbnz = 0xb900,
    /// 16-bit Thumb `Rev` form.
    Rev = 0xba00,
    /// 16-bit Thumb `Rev16` form.
    Rev16 = 0xba40,
    /// 16-bit Thumb `Hlt` form.
    Hlt = 0xba80,
    /// 16-bit Thumb `Revsh` form.
    Revsh = 0xbac0,
    /// 16-bit Thumb `Pop` form.
    Pop = 0xbc00,
    /// 16-bit Thumb `Bkpt` form.
    Bkpt = 0xbe00,
    /// 16-bit Thumb `Nop` form.
    Nop = 0xbf00,
    /// 16-bit Thumb `It` form.
    It = 0xbf01,
    /// 16-bit Thumb `Yield` form.
    Yield = 0xbf10,
    /// 16-bit Thumb `Wfe` form.
    Wfe = 0xbf20,
    /// 16-bit Thumb `Wfi` form.
    Wfi = 0xbf30,
    /// 16-bit Thumb `Sev` form.
    Sev = 0xbf40,
    /// 16-bit Thumb `Sevl` form.
    Sevl = 0xbf50,
    /// 16-bit Thumb `Hint` form.
    Hint = 0xbf60,
    /// 16-bit Thumb `Stm` form.
    Stm = 0xc000,
    /// 16-bit Thumb `Ldm` form.
    Ldm = 0xc800,
    /// 16-bit Thumb `BCond` form.
    BCond = 0xd000,
    /// 16-bit Thumb `Udf` form.
    Udf = 0xde00,
    /// 16-bit Thumb `Svc` form.
    Svc = 0xdf00,
    /// 16-bit Thumb `B` form.
    B = 0xe000,
}
use Op::*;

const ALL: &[Op] = &[
    LslImm, LsrImm, AsrImm, AddLow, SubLow, AddImm3, SubImm3, MovImm, CmpImm, AddImm8, SubImm8,
    And, Eor, LslReg, LsrReg, AsrReg, Adc, Sbc, Ror, Tst, Rsb, CmpLow, Cmn, Orr, Mul, Bic, Mvn,
    AddReg, CmpHigh, MovReg, Bx, Bxns, Blx, Blxns, LdrLiteral, StrReg, StrhReg, StrbReg, LdrsbReg,
    LdrReg, LdrhReg, LdrbReg, LdrshReg, Str, Ldr, Strb, Ldrb, Strh, Ldrh, StrSp, LdrSp, Adr,
    AddSpImm, AddSp, SubSp, Cbz, Sxth, Sxtb, Uxth, Uxtb, Push, Setpan, Setend, Cpsie, Cpsid, Cbnz,
    Rev, Rev16, Hlt, Revsh, Pop, Bkpt, Nop, It, Yield, Wfe, Wfi, Sev, Sevl, Hint, Stm, Ldm, BCond,
    Udf, Svc, B,
];

/// Available form identities only. Decode may return a disabled BXNS/BLXNS
/// on an M-profile without the Security Extension.
pub fn forms(p: Profile) -> impl Iterator<Item = Op> {
    let valid = p.mode == 16 && check_profile(p).is_ok();
    ALL.iter().copied().filter(move |op| valid && op.enabled(p))
}
impl Op {
    /// Return the canonical 16-bit Thumb form ID.
    pub const fn code(self) -> u32 {
        self as u32
    }
    /// Resolve a canonical 16-bit Thumb form ID.
    pub fn from_code(code: u32) -> Option<Self> {
        ALL.binary_search_by_key(&code, |op| op.code())
            .ok()
            .map(|pos| ALL[pos])
    }
    /// Recover the 16-bit Thumb form of `i`.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        if i.profile.target != Target::Arm || i.profile.mode != 16 {
            return None;
        }
        Self::from_code(i.code)
    }
    fn enabled(self, p: Profile) -> bool {
        let m = p.options & M_PROFILE != 0;
        match self {
            Bxns | Blxns => m && p.extensions_1 & status::SECURITY != 0,
            It => !baseline(p),
            Setpan | Setend | Hlt | Sevl => !m,
            _ => true,
        }
    }

    /// One editable instance at IP zero with an empty incoming predicate.
    #[cfg(feature = "asm")]
    pub fn example(self, p: Profile) -> Result<Instruction<'static>> {
        validate(p, 0)?;
        if p.mode != 16 || !self.enabled(p) {
            return Err(Error::Profile);
        }
        let word = self.code()
            | match self {
                Push | Pop => 1,
                Cpsie | Cpsid | Stm | Ldm => 2,
                CmpHigh => 0x40,
                _ => 0,
            };
        let mut i = Instruction::new(p, 0, &[], 0, "");
        arm32::thumb(&mut i, word, State::default())?;
        if i.code != self.code() || !i.available {
            return Err(Error::Invalid);
        }
        i.advance = 2;
        Ok(i)
    }

    /// The condition argument applies only to BCond (Eq through Le). Pass
    /// Al otherwise. IT takes the first condition and mask as immediates.
    /// The incoming IT state determines the predicate of each slot.
    #[cfg(feature = "asm")]
    pub fn assemble(
        self,
        p: Profile,
        ip: u64,
        cc: Condition32,
        state: State,
        args: &[Operand<'_>],
    ) -> Result<(Instruction<'static>, State)> {
        validate(p, ip)?;
        if p.mode != 16 || !self.enabled(p) {
            return Err(Error::Profile);
        }
        if (self == BCond) == (cc == Condition32::Al)
            || args.len() > 3
            || args.contains(&Operand::None)
        {
            return Err(Error::Operand);
        }
        let mut request = Instruction::new(p, ip, &[], self.code(), "");
        request.operands[..args.len()].copy_from_slice(args);
        if self == BCond {
            pred(&mut request, cc as u32);
        }
        let (w, n) = arm32::encode_thumb(&request, ip)?;
        if n != 2 || w >= 0xe800 {
            return Err(Error::Operand);
        }
        let mut i = Instruction::new(p, ip, &[], 0, "");
        let next = arm32::thumb(&mut i, w, state)?;
        if !i.available || i.code != request.code || i.operands != request.operands {
            return Err(Error::Operand);
        }
        i.advance = 2;
        Ok((i, next))
    }
}
