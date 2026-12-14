//! Two-byte Thumb instructions and Armv8.0-M Baseline profile restrictions.
//! See THUMB16.md for spellings that also have a wide encoding.
use super::*;

/// In Profile::extensions_hi, select Armv8.0-M without the Main Extension.
/// Requires M_PROFILE. The optional Security Extension remains independent.
pub const BASELINE: u64 = 1 << 4;
pub(crate) fn baseline(p: Profile) -> bool {
    p.extensions_hi & BASELINE != 0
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
    LslImm = 0,
    LsrImm = 0x0800,
    AsrImm = 0x1000,
    AddLow = 0x1800,
    SubLow = 0x1a00,
    AddImm3 = 0x1c00,
    SubImm3 = 0x1e00,
    MovImm = 0x2000,
    CmpImm = 0x2800,
    AddImm8 = 0x3000,
    SubImm8 = 0x3800,
    And = 0x4000,
    Eor = 0x4040,
    LslReg = 0x4080,
    LsrReg = 0x40c0,
    AsrReg = 0x4100,
    Adc = 0x4140,
    Sbc = 0x4180,
    Ror = 0x41c0,
    Tst = 0x4200,
    Rsb = 0x4240,
    CmpLow = 0x4280,
    Cmn = 0x42c0,
    Orr = 0x4300,
    Mul = 0x4340,
    Bic = 0x4380,
    Mvn = 0x43c0,
    AddReg = 0x4400,
    CmpHigh = 0x4500,
    MovReg = 0x4600,
    Bx = 0x4700,
    Bxns = 0x4704,
    Blx = 0x4780,
    Blxns = 0x4784,
    LdrLiteral = 0x4800,
    StrReg = 0x5000,
    StrhReg = 0x5200,
    StrbReg = 0x5400,
    LdrsbReg = 0x5600,
    LdrReg = 0x5800,
    LdrhReg = 0x5a00,
    LdrbReg = 0x5c00,
    LdrshReg = 0x5e00,
    Str = 0x6000,
    Ldr = 0x6800,
    Strb = 0x7000,
    Ldrb = 0x7800,
    Strh = 0x8000,
    Ldrh = 0x8800,
    StrSp = 0x9000,
    LdrSp = 0x9800,
    Adr = 0xa000,
    AddSpImm = 0xa800,
    AddSp = 0xb000,
    SubSp = 0xb080,
    Cbz = 0xb100,
    Sxth = 0xb200,
    Sxtb = 0xb240,
    Uxth = 0xb280,
    Uxtb = 0xb2c0,
    Push = 0xb400,
    Setpan = 0xb610,
    Setend = 0xb650,
    Cpsie = 0xb660,
    Cpsid = 0xb670,
    Cbnz = 0xb900,
    Rev = 0xba00,
    Rev16 = 0xba40,
    Hlt = 0xba80,
    Revsh = 0xbac0,
    Pop = 0xbc00,
    Bkpt = 0xbe00,
    Nop = 0xbf00,
    It = 0xbf01,
    Yield = 0xbf10,
    Wfe = 0xbf20,
    Wfi = 0xbf30,
    Sev = 0xbf40,
    Sevl = 0xbf50,
    Hint = 0xbf60,
    Stm = 0xc000,
    Ldm = 0xc800,
    BCond = 0xd000,
    Udf = 0xde00,
    Svc = 0xdf00,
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
    pub const fn code(self) -> u32 {
        self as u32
    }
    pub fn from_code(code: u32) -> Option<Self> {
        ALL.binary_search_by_key(&code, |op| op.code())
            .ok()
            .map(|pos| ALL[pos])
    }
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        if i.profile.target != Target::Arm || i.profile.mode != 16 {
            return None;
        }
        Self::from_code(i.code)
    }
    fn enabled(self, p: Profile) -> bool {
        let m = p.options & M_PROFILE != 0;
        match self {
            Bxns | Blxns => m && p.extensions_hi & status::SECURITY != 0,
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
