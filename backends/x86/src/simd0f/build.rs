use super::*;

/// A legacy or VEX 0F recipe, with separate constants for distinct
/// register/memory directions and MOVQ alternatives.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Simd0f(u8, u8, u8);
impl Simd0f {
    /// `movlps`, map 0F opcode 12h.
    pub const MOVLPS: Self = Self(0x12, 0, 0);
    /// `movhlps`, map 0F opcode 12h.
    pub const MOVHLPS: Self = Self(0x12, 0, 1);
    /// `movlpd`, map 0F opcode 12h.
    pub const MOVLPD: Self = Self(0x12, 1, 0);
    /// `movsldup`, map 0F opcode 12h.
    pub const MOVSLDUP: Self = Self(0x12, 2, 0);
    /// `movddup`, map 0F opcode 12h.
    pub const MOVDDUP: Self = Self(0x12, 3, 0);
    /// `movlps` storing to memory, map 0F opcode 13h.
    pub const MOVLPS_STORE: Self = Self(0x13, 0, 0);
    /// `movlpd` storing to memory, map 0F opcode 13h.
    pub const MOVLPD_STORE: Self = Self(0x13, 1, 0);
    /// `movhps`, map 0F opcode 16h.
    pub const MOVHPS: Self = Self(0x16, 0, 0);
    /// `movlhps`, map 0F opcode 16h.
    pub const MOVLHPS: Self = Self(0x16, 0, 1);
    /// `movhpd`, map 0F opcode 16h.
    pub const MOVHPD: Self = Self(0x16, 1, 0);
    /// `movshdup`, map 0F opcode 16h.
    pub const MOVSHDUP: Self = Self(0x16, 2, 0);
    /// `movhps` storing to memory, map 0F opcode 17h.
    pub const MOVHPS_STORE: Self = Self(0x17, 0, 0);
    /// `movhpd` storing to memory, map 0F opcode 17h.
    pub const MOVHPD_STORE: Self = Self(0x17, 1, 0);
    /// `cvtsi2ss`, map 0F opcode 2Ah.
    pub const CVTSI2SS: Self = Self(0x2a, 2, 0);
    /// `cvtsi2sd`, map 0F opcode 2Ah.
    pub const CVTSI2SD: Self = Self(0x2a, 3, 0);
    /// `movntps`, map 0F opcode 2Bh.
    pub const MOVNTPS: Self = Self(0x2b, 0, 0);
    /// `movntpd`, map 0F opcode 2Bh.
    pub const MOVNTPD: Self = Self(0x2b, 1, 0);
    /// `movntss`, map 0F opcode 2Bh.
    pub const MOVNTSS: Self = Self(0x2b, 2, 0);
    /// `movntsd`, map 0F opcode 2Bh.
    pub const MOVNTSD: Self = Self(0x2b, 3, 0);
    /// `cvttss2si`, map 0F opcode 2Ch.
    pub const CVTTSS2SI: Self = Self(0x2c, 2, 0);
    /// `cvttsd2si`, map 0F opcode 2Ch.
    pub const CVTTSD2SI: Self = Self(0x2c, 3, 0);
    /// `cvtss2si`, map 0F opcode 2Dh.
    pub const CVTSS2SI: Self = Self(0x2d, 2, 0);
    /// `cvtsd2si`, map 0F opcode 2Dh.
    pub const CVTSD2SI: Self = Self(0x2d, 3, 0);
    /// `movmskps`, map 0F opcode 50h.
    pub const MOVMSKPS: Self = Self(0x50, 0, 0);
    /// `movmskpd`, map 0F opcode 50h.
    pub const MOVMSKPD: Self = Self(0x50, 1, 0);
    /// `packsswb`, map 0F opcode 63h.
    pub const PACKSSWB: Self = Self(0x63, 1, 0);
    /// `movd`, map 0F opcode 6Eh.
    pub const MOVD: Self = Self(0x6e, 1, 0);
    /// `movq` from a general register, map 0F opcode 6Eh.
    pub const MOVQ_FROM_GPR: Self = Self(0x6e, 5, 0);
    /// `psrlw`, map 0F opcode 71h.
    pub const PSRLW: Self = Self(0x71, 1, 2);
    /// `psraw`, map 0F opcode 71h.
    pub const PSRAW: Self = Self(0x71, 1, 4);
    /// `psllw`, map 0F opcode 71h.
    pub const PSLLW: Self = Self(0x71, 1, 6);
    /// `psrld`, map 0F opcode 72h.
    pub const PSRLD: Self = Self(0x72, 1, 2);
    /// `psrad`, map 0F opcode 72h.
    pub const PSRAD: Self = Self(0x72, 1, 4);
    /// `pslld`, map 0F opcode 72h.
    pub const PSLLD: Self = Self(0x72, 1, 6);
    /// `psrlq`, map 0F opcode 73h.
    pub const PSRLQ: Self = Self(0x73, 1, 2);
    /// `psrldq`, map 0F opcode 73h.
    pub const PSRLDQ: Self = Self(0x73, 1, 3);
    /// `psllq`, map 0F opcode 73h.
    pub const PSLLQ: Self = Self(0x73, 1, 6);
    /// `pslldq`, map 0F opcode 73h.
    pub const PSLLDQ: Self = Self(0x73, 1, 7);
    /// `extrq` with immediate field length and index, map 0F opcode 78h.
    pub const EXTRQ_IMM: Self = Self(0x78, 1, 0);
    /// `insertq` with immediate field length and index, map 0F opcode 78h.
    pub const INSERTQ_IMM: Self = Self(0x78, 3, 0);
    /// `extrq`, map 0F opcode 79h.
    pub const EXTRQ: Self = Self(0x79, 1, 0);
    /// `insertq`, map 0F opcode 79h.
    pub const INSERTQ: Self = Self(0x79, 3, 0);
    /// `haddpd`, map 0F opcode 7Ch.
    pub const HADDPD: Self = Self(0x7c, 1, 0);
    /// `haddps`, map 0F opcode 7Ch.
    pub const HADDPS: Self = Self(0x7c, 3, 0);
    /// `hsubpd`, map 0F opcode 7Dh.
    pub const HSUBPD: Self = Self(0x7d, 1, 0);
    /// `hsubps`, map 0F opcode 7Dh.
    pub const HSUBPS: Self = Self(0x7d, 3, 0);
    /// `movd` to a general register or memory, map 0F opcode 7Eh.
    pub const MOVD_STORE: Self = Self(0x7e, 1, 0);
    /// `movq` to a general register, map 0F opcode 7Eh.
    pub const MOVQ_TO_GPR: Self = Self(0x7e, 5, 0);
    /// `movq` into a vector register, with F3, map 0F opcode 7Eh.
    pub const MOVQ: Self = Self(0x7e, 2, 0);
    /// `ldmxcsr`, map 0F opcode AEh.
    pub const LDMXCSR: Self = Self(0xae, 0, 2);
    /// `stmxcsr`, map 0F opcode AEh.
    pub const STMXCSR: Self = Self(0xae, 0, 3);
    /// `lfence`, map 0F opcode AEh.
    pub const LFENCE: Self = Self(0xae, 5, 0);
    /// `mfence`, map 0F opcode AEh.
    pub const MFENCE: Self = Self(0xae, 6, 0);
    /// `sfence`, map 0F opcode AEh.
    pub const SFENCE: Self = Self(0xae, 7, 0);
    /// `cmpps`, map 0F opcode C2h.
    pub const CMPPS: Self = Self(0xc2, 0, 0);
    /// `cmppd`, map 0F opcode C2h.
    pub const CMPPD: Self = Self(0xc2, 1, 0);
    /// `cmpss`, map 0F opcode C2h.
    pub const CMPSS: Self = Self(0xc2, 2, 0);
    /// `cmpsd`, map 0F opcode C2h.
    pub const CMPSD: Self = Self(0xc2, 3, 0);
    /// `movnti`, map 0F opcode C3h.
    pub const MOVNTI: Self = Self(0xc3, 0, 0);
    /// `pinsrw`, map 0F opcode C4h.
    pub const PINSRW: Self = Self(0xc4, 1, 0);
    /// `pextrw`, map 0F opcode C5h.
    pub const PEXTRW: Self = Self(0xc5, 1, 0);
    /// `shufps`, map 0F opcode C6h.
    pub const SHUFPS: Self = Self(0xc6, 0, 0);
    /// `shufpd`, map 0F opcode C6h.
    pub const SHUFPD: Self = Self(0xc6, 1, 0);
    /// `addsubpd`, map 0F opcode D0h.
    pub const ADDSUBPD: Self = Self(0xd0, 1, 0);
    /// `addsubps`, map 0F opcode D0h.
    pub const ADDSUBPS: Self = Self(0xd0, 3, 0);
    /// `movq` from a vector register, map 0F opcode D6h.
    pub const MOVQ_STORE: Self = Self(0xd6, 1, 0);
    /// `pmovmskb`, map 0F opcode D7h.
    pub const PMOVMSKB: Self = Self(0xd7, 1, 0);
    /// `movntdq`, map 0F opcode E7h.
    pub const MOVNTDQ: Self = Self(0xe7, 1, 0);
    /// `lddqu`, map 0F opcode F0h.
    pub const LDDQU: Self = Self(0xf0, 3, 0);
    /// `maskmovdqu`, map 0F opcode F7h.
    pub const MASKMOVDQU: Self = Self(0xf7, 1, 0);

    /// Select a specific register-mode r/m alias of a fence. The plain
    /// LFENCE, MFENCE and SFENCE constants use the standard encoding.
    pub fn fence_alias(self, rm: u8) -> Result<Self> {
        if self.0 != 0xae || self.1 < 5 || rm > 7 {
            return Err(Error::Operand);
        }
        Ok(Self(self.0, self.1, rm))
    }

    /// Build in Intel operand order, inferring the vector length from
    /// registers. MASKMOVDQU accepts an optional first DS:(E/R)DI operand.
    /// Use Evex0f for EVEX-specific recipes and decorations.
    pub fn build(
        self,
        p: Profile,
        encoding: VectorEncoding,
        args: &[Operand<'_>],
    ) -> Result<Instruction<'static>> {
        check(p)?;
        let vex = match encoding {
            VectorEncoding::Legacy => false,
            VectorEncoding::Vex => true,
            VectorEncoding::Evex(_) => return Err(Error::Operand),
        };
        let Self(b, mut g, sub) = self;
        let op = if vex { 0x300 } else { 0x200 } | u16::from(b);
        if self == Self::MASKMOVDQU
            && let &[a, b] = args
        {
            return construct::make(
                p,
                op,
                g,
                16,
                0,
                &[strings::memory(7, p.mode as u8, 16), a, b],
            );
        }
        let mut vl = 16;
        for &arg in args {
            if let Operand::Reg(id) = arg
                && Register::from_id(id)?.bits() == 256
            {
                vl = 32;
            }
        }
        if wide_capable(b, g) && !matches!(b, 0x6e | 0x7e) {
            let slot = if b == 0xc3 {
                1
            } else if gpr_reg(b) {
                0
            } else {
                1 + usize::from(vex)
            };
            let bits = match args.get(slot) {
                Some(Operand::Reg(id)) => Register::from_id(*id)?.bits(),
                Some(Operand::Mem(m)) => m.width,
                _ => return Err(Error::Operand),
            };
            g |= u8::from(bits == 64) << 2;
        }
        construct::make_with_subop(p, op, g, form_size(b, g, vl), 0, args, sub)
    }
}
