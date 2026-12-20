//! Armv8-M Mainline generic coprocessors. A coprocessor number configured
//! for CDE selects an entirely different instruction set. The contents of
//! the coprocessor, access permissions and custom operations are unknown.
use super::*;
use Operand::Index;
use coprocessor::Op as Transfer;

use thumb16::BASELINE;
const CP_TAG: u32 = 12 << 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
/// Generic M-profile coprocessor instruction kind.
pub enum Kind {
    /// Coprocessor data processing (`CDP`/`CDP2`).
    Cdp,
    /// Move to coprocessor from register (`MCR`/`MCR2`).
    Mcr,
    /// Move to register from coprocessor (`MRC`/`MRC2`).
    Mrc,
    /// Move to coprocessor from register pair (`MCRR`/`MCRR2`).
    Mcrr,
    /// Move to register pair from coprocessor (`MRRC`/`MRRC2`).
    Mrrc,
    /// Load coprocessor (`LDC`/`LDC2`).
    Ldc,
    /// Store coprocessor (`STC`/`STC2`).
    Stc,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
/// Operand/addressing shape of a generic coprocessor instruction.
pub enum Address {
    /// Register-only transfer (no memory operand).
    Registers,
    /// Immediate offset without writeback.
    Offset,
    /// Pre-indexed addressing with writeback.
    Pre,
    /// Post-indexed addressing with writeback.
    Post,
    /// Unindexed option form.
    Unindexed,
    /// PC-relative literal addressing.
    Literal,
}

/// The second encoding has a '2' suffix and permits IT just like the first.
/// Long passes the D bit to the coprocessor. It does not fix a word count.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Op {
    transfer: Option<Transfer>,
    second: bool,
    long: bool,
}

/// 46 distinct forms. The CP number and selectors are explicit operands.
pub fn forms() -> impl Iterator<Item = Op> {
    [false, true].into_iter().flat_map(|second| {
        core::iter::once(Op {
            transfer: None,
            second,
            long: false,
        })
        .chain(Transfer::ALL.into_iter().flat_map(move |t| {
            [false, true]
                .into_iter()
                .filter(move |&long| !long || t.arity() != 5)
                .map(move |long| Op {
                    transfer: Some(t),
                    second,
                    long,
                })
        }))
    })
}

impl Op {
    /// Construct a generic coprocessor form descriptor, if valid.
    pub const fn new(kind: Kind, second: bool, long: bool, address: Address) -> Option<Self> {
        use Address::*;
        use Kind::*;
        if long && matches!(address, Registers) {
            return None;
        }
        let transfer = match (kind, address) {
            (Cdp, Registers) => None,
            (Mcr, Registers) => Some(Transfer::Mcr),
            (Mrc, Registers) => Some(Transfer::Mrc),
            (Mcrr, Registers) => Some(Transfer::Mcrr),
            (Mrrc, Registers) => Some(Transfer::Mrrc),
            (Ldc, Offset) => Some(Transfer::LdcOffset),
            (Ldc, Pre) => Some(Transfer::LdcPre),
            (Ldc, Post) => Some(Transfer::LdcPost),
            (Ldc, Unindexed) => Some(Transfer::LdcOption),
            (Ldc, Literal) => Some(Transfer::LdcLiteral),
            (Stc, Offset) => Some(Transfer::StcOffset),
            (Stc, Pre) => Some(Transfer::StcPre),
            (Stc, Post) => Some(Transfer::StcPost),
            (Stc, Unindexed) => Some(Transfer::StcOption),
            _ => return None,
        };
        Some(Self {
            transfer,
            second,
            long,
        })
    }
    /// Coprocessor operation kind.
    pub const fn kind(self) -> Kind {
        use Transfer::*;
        match self.transfer {
            None => Kind::Cdp,
            Some(Mcr) => Kind::Mcr,
            Some(Mrc) => Kind::Mrc,
            Some(Mcrr) => Kind::Mcrr,
            Some(Mrrc) => Kind::Mrrc,
            Some(LdcOffset | LdcLiteral | LdcOption | LdcPre | LdcPost) => Kind::Ldc,
            Some(StcOffset | StcOption | StcPre | StcPost) => Kind::Stc,
        }
    }
    /// Addressing mode.
    pub const fn address(self) -> Address {
        use Transfer::*;
        match self.transfer {
            Some(LdcLiteral) => Address::Literal,
            Some(LdcOffset | StcOffset) => Address::Offset,
            Some(LdcOption | StcOption) => Address::Unindexed,
            Some(LdcPre | StcPre) => Address::Pre,
            Some(LdcPost | StcPost) => Address::Post,
            _ => Address::Registers,
        }
    }
    /// Whether this is the `2`-suffixed encoding variant.
    pub const fn second(self) -> bool {
        self.second
    }
    /// Whether the `L` (long transfer) bit is set.
    pub const fn long(self) -> bool {
        self.long
    }
    /// Whether the base register is updated.
    pub const fn writeback(self) -> bool {
        matches!(self.address(), Address::Pre | Address::Post)
    }
    /// Number of explicit operands.
    pub const fn arity(self) -> usize {
        match self.transfer {
            None => 5,
            Some(t) => t.arity(),
        }
    }
    /// Base assembler mnemonic.
    pub const fn name(self) -> &'static str {
        use Kind::*;
        let names = match self.kind() {
            Cdp => ["cdp", "cdp2"],
            Mcr => ["mcr", "mcr2"],
            Mrc => ["mrc", "mrc2"],
            Mcrr => ["mcrr", "mcrr2"],
            Mrrc => ["mrrc", "mrrc2"],
            Ldc if self.long => ["ldcl", "ldc2l"],
            Stc if self.long => ["stcl", "stc2l"],
            Ldc => ["ldc", "ldc2"],
            Stc => ["stc", "stc2"],
        };
        names[self.second as usize]
    }
    /// The form ID fixes the CP field at 12 to separate generic forms
    /// from CDE and A-profile system instructions. This is not a default CP.
    pub const fn code(self) -> u32 {
        let base = match self.transfer {
            None => 0xee00_0000,
            Some(t) => 0xe000_0000 | (t as u32 & !0xff00),
        };
        base | CP_TAG | (self.second as u32) << 28 | (self.long as u32) << 22
    }
    fn select(w: u32) -> Option<Self> {
        let transfer = if w & 0x0f00_0010 == 0x0e00_0000 {
            None
        } else {
            Some(coprocessor::transfer_shape(w)?)
        };
        let long = transfer.is_some_and(|t| t.arity() != 5) && w & (1 << 22) != 0;
        Some(Self {
            transfer,
            second: w & (1 << 28) != 0,
            long,
        })
    }
    /// Resolve a canonical form ID.
    pub fn from_code(code: u32) -> Option<Self> {
        if code & 0xec00_0f00 != 0xec00_0000 | CP_TAG {
            return None;
        }
        Self::select(code).filter(|op| op.code() == code)
    }
    /// Recover the generic coprocessor form of `i`.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        if i.profile.target != Target::Arm
            || i.profile.mode != 16
            || i.profile.options & M_PROFILE == 0
        {
            return None;
        }
        Self::from_code(i.code)
    }

    fn constrained(self, ops: &[Operand<'_>; 5]) -> bool {
        use Kind::*;
        match self.kind() {
            Cdp => false,
            Mcr | Mrc => matches!(ops[2], Reg(13 | 15)),
            Mrrc | Mcrr => {
                matches!(ops[2], Reg(13 | 15))
                    || matches!(ops[3], Reg(13 | 15))
                    || self.kind() == Mrrc && ops[2] == ops[3]
            }
            Ldc | Stc => {
                matches!(ops[2], Mem(Memory { base: 15, .. }))
                    != (self.address() == Address::Literal)
            }
        }
    }

    #[cfg(feature = "encode")]
    pub(super) fn pack(self, i: &Instruction<'_>, ip: u64) -> Result<u32> {
        let Index(cp @ (0..=7 | 12 | 13)) = i.operands[0] else {
            return Err(Error::Operand);
        };
        if cp >= 8 || i.profile.extensions_1 & (BASELINE | cde::extension(cp as u8)) != 0 {
            return Err(Error::Profile);
        }
        if i.operands().len() != self.arity() || self.constrained(&i.operands) {
            return Err(Error::Operand);
        }
        let fields = if let Some(t) = self.transfer {
            coprocessor::fields(i, ip, t)?
        } else {
            let [_, a, Index(d @ 0..=15), Index(nm @ 0..=255), b] = i.operands else {
                return Err(Error::Operand);
            };
            let (a, b) = (imm(a)?, imm(b)?);
            if a > 15 || b > 7 {
                return Err(Error::Range);
            }
            a << 20 | (nm >> 4) << 16 | d << 12 | b << 5 | nm & 15
        };
        Ok(self.code() & !CP_TAG | cp << 8 | fields)
    }

    /// The first operand is Index(cp). See MCP.md for selector packing.
    #[cfg(feature = "asm")]
    pub fn assemble(
        self,
        p: Profile,
        ip: u64,
        state: State,
        args: &[Operand<'_>],
    ) -> Result<(Instruction<'static>, State)> {
        validate(p, ip)?;
        if p.mode != 16 || p.options & M_PROFILE == 0 {
            return Err(Error::Profile);
        }
        if args.len() != self.arity() || args.contains(&Operand::None) {
            return Err(Error::Operand);
        }
        let mut req = Instruction::new(p, ip, &[], self.code(), self.name());
        req.operands[..args.len()].copy_from_slice(args);
        let w = self.pack(&req, ip)?;
        let mut i = Instruction::new(p, ip, &[], 0, "");
        let next = arm32::thumb(&mut i, w, state)?;
        if i.code != self.code() || i.operands != req.operands || !i.available {
            return Err(Error::Operand);
        }
        i.advance = 4;
        Ok((i, next))
    }
    #[cfg(feature = "asm")]
    /// Return an available representative instruction at address zero.
    pub fn example(self) -> Result<Instruction<'static>> {
        use Kind::*;
        let p = THUMB.with_options(M_PROFILE);
        let cp = Index(0);
        let args = match self.kind() {
            Cdp => [cp, Imm(15), Index(4), Index(0x5a), Imm(7)],
            Mcr | Mrc => [cp, Imm(7), Reg(2), Index(0xa6), Imm(4)],
            Mcrr | Mrrc => [cp, Imm(15), Reg(0), Reg(1), Index(9)],
            Ldc | Stc => {
                let mut m = memory(4, 8, 32);
                if self.address() == Address::Literal {
                    m.base = 15;
                    m.target = Some(12);
                    m.displacement = 0;
                } else if self.address() == Address::Unindexed {
                    m.displacement = 0
                }
                [cp, Index(9), Mem(m), Imm(51), Operand::None]
            }
        };
        Ok(self
            .assemble(p, 0, State::default(), &args[..self.arity()])?
            .0)
    }
    #[cfg(feature = "format")]
    pub(super) fn render(
        self,
        i: &Instruction<'_>,
        o: &mut varcha_core::printing::Printer<'_, '_>,
        conditions: [&str; 16],
    ) -> core::fmt::Result {
        o.group(varcha_core::printing::Role::Mnemonic, |o| {
            o.write_str(self.name())?;
            if let Some(cc) = condition(i) {
                o.write_str(conditions[cc as usize])?
            }
            Ok(())
        })?;
        coprocessor::render_fields(
            i,
            self.arity(),
            self.writeback(),
            self.address() == Address::Literal,
            o,
        )
    }
}

/// Called after CDE and the common VPT check. CP8..11 and CP14..15
/// are floating-point, vector and special register encodings.
pub(super) fn decode(i: &mut Instruction<'_>, w: u32) -> Result<bool> {
    let cp = w >> 8 & 15;
    if w & 0xec00_0000 != 0xec00_0000 || w >> 24 & 3 == 3 || !matches!(cp, 0..=7 | 12 | 13) {
        return Ok(false);
    }
    let op = Op::select(w).ok_or(Error::Invalid)?;
    if let Some(t) = op.transfer {
        coprocessor::unpack(i, w, op.code(), t)?;
        i.mnemonic = op.name();
    } else {
        // CP state can be read and written. No architectural core register
        // access follows from the names of the three internal selectors.
        set(
            i,
            op.code(),
            op.name(),
            &[
                Index(cp),
                Imm((w >> 20 & 15).into()),
                Index(w >> 12 & 15),
                Index((w >> 16 & 15) << 4 | w & 15),
                Imm((w >> 5 & 7).into()),
            ],
            1,
            1,
        );
    }
    i.available = cp < 8 && i.profile.extensions_1 & BASELINE == 0 && !op.constrained(&i.operands);
    Ok(true)
}

/// Core registers are numbered r0..r15. R15 denotes a literal address
/// base only on valid encodings. MRC to APSR_NZCV uses the flag masks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Info {
    /// Generic coprocessor form descriptor.
    pub op: Op,
    /// Coprocessor number.
    pub coprocessor: u8,
    /// Bitmask of general-purpose registers read.
    pub gpr_read: u16,
    /// Bitmask of general-purpose registers written.
    pub gpr_written: u16,
    /// Whether the encoding violates operand constraints.
    pub constrained: bool,
    /// Whether the coprocessor number is reserved.
    pub reserved_cp: bool,
}
/// Extract generic coprocessor metadata from `i`.
pub fn info(i: &Instruction<'_>) -> Option<Info> {
    let op = Op::of(i)?;
    if i.operands().len() != op.arity() {
        return None;
    }
    let Index(cp @ (0..=7 | 12 | 13)) = i.operands[0] else {
        return None;
    };
    if i.profile.extensions_1 & cde::extension(cp as u8) != 0 {
        return None;
    }
    let (mut gpr_read, mut gpr_written) = (0, 0);
    for (slot, arg) in i.operands().iter().enumerate() {
        match *arg {
            Reg(r @ 0..=15) => {
                if i.effects.reads & (1 << slot) != 0 {
                    gpr_read |= 1 << r
                }
                if i.effects.writes & (1 << slot) != 0 {
                    gpr_written |= 1 << r
                }
            }
            Mem(Memory {
                base: r @ 0..=15, ..
            }) => {
                gpr_read |= 1 << r;
                if op.writeback() {
                    gpr_written |= 1 << r
                }
            }
            Reg(vfp::APSR_NZCV) | Index(_) | Imm(_) => (),
            _ => return None,
        }
    }
    Some(Info {
        op,
        coprocessor: cp as u8,
        gpr_read,
        gpr_written,
        constrained: op.constrained(&i.operands),
        reserved_cp: cp >= 8,
    })
}
