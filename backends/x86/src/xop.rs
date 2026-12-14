//! AMD XOP. Map A's only two opcodes fit the unused 10h/12h holes of
//! internal map 8. The wire maps remain distinct, including on invalid input.
use super::*;
use forms::{Form, Slot};

pub(super) fn contains(op: u16) -> bool {
    (0x800..=0x9ff).contains(&op)
}

/// True for AMD's 8F-prefixed vector, TBM and LWP forms, excluding POP.
pub fn is_xop(i: &Instruction<'_>) -> bool {
    i.profile.target == Target::X86 && contains(forms::key(i.code))
}

pub(super) fn key(map: u8, opcode: u8) -> Result<u16> {
    let base = match (map, opcode) {
        (8, 0x10 | 0x12) => return Err(Error::Invalid),
        (8, _) | (10, 0x10 | 0x12) => 0x800,
        (9, _) => 0x900,
        _ => return Err(Error::Invalid),
    };
    Ok(base | u16::from(opcode))
}
#[cfg(feature = "encode")]
pub(super) fn map(op: u16) -> u8 {
    if matches!(op, 0x810 | 0x812) {
        10
    } else {
        (op >> 8) as u8
    }
}

pub(super) fn grouped(op: u16) -> bool {
    matches!(op, 0x901 | 0x902 | 0x912 | 0x812)
}
fn scalar(op: u16) -> bool {
    op == 0x810 || grouped(op)
}
pub(super) fn fields(op: u16, mode: u32, payload: u8) -> Result<(u8, u8)> {
    if payload & 3 != 0 {
        return Err(Error::Invalid);
    }
    let w = payload >> 7;
    let long = payload & 4 != 0;
    if scalar(op) {
        if long {
            return Err(Error::Invalid);
        }
        Ok((if mode == 64 && w != 0 { 8 } else { 4 }, 0))
    } else {
        Ok((if long { 32 } else { 16 }, w))
    }
}
#[cfg(feature = "encode")]
pub(super) fn wide(f: Form) -> bool {
    if scalar(f.op) { f.size == 8 } else { f.g == 1 }
}
pub(super) fn tail(op: u16) -> bool {
    packed_register(op) || matches!(op, 0x8cc..=0x8cf | 0x8ec..=0x8ef)
}
pub(super) const fn packed_register(op: u16) -> bool {
    op >= 0x885 && op <= 0x8b6
}
pub(super) const fn swap(f: Form) -> bool {
    matches!(f.op, 0x8a2 | 0x8a3) && f.g == 1
}

pub(super) fn available(p: Profile, op: u16) -> bool {
    match op {
        0x810 | 0x901 | 0x902 => p.extensions & TBM != 0,
        0x812 | 0x912 => p.extensions & LWP != 0,
        _ => p.options & XOP != 0 && p.options & (AVX | AVX2) != 0,
    }
}

/// AMD XOP operation. Use `build` for fresh construction, or `from_code`
/// to retain a specific W-bit register ordering after editing.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct Xop(u16, u8);
impl Xop {
    pub const BEXTR: Self = Self(0x810, 0);
    pub const LWPINS: Self = Self(0x812, 0);
    pub const LWPVAL: Self = Self(0x812, 1);
    pub const BLCFILL: Self = Self(0x901, 1);
    pub const BLSFILL: Self = Self(0x901, 2);
    pub const BLCS: Self = Self(0x901, 3);
    pub const TZMSK: Self = Self(0x901, 4);
    pub const BLCIC: Self = Self(0x901, 5);
    pub const BLSIC: Self = Self(0x901, 6);
    pub const T1MSKC: Self = Self(0x901, 7);
    pub const BLCMSK: Self = Self(0x902, 1);
    pub const BLCI: Self = Self(0x902, 6);
    pub const LLWPCB: Self = Self(0x912, 0);
    pub const SLWPCB: Self = Self(0x912, 1);

    pub const VPMACSSWW: Self = Self(0x885, 0);
    pub const VPMACSSWD: Self = Self(0x886, 0);
    pub const VPMACSSDQL: Self = Self(0x887, 0);
    pub const VPMACSSDD: Self = Self(0x88e, 0);
    pub const VPMACSSDQH: Self = Self(0x88f, 0);
    pub const VPMACSWW: Self = Self(0x895, 0);
    pub const VPMACSWD: Self = Self(0x896, 0);
    pub const VPMACSDQL: Self = Self(0x897, 0);
    pub const VPMACSDD: Self = Self(0x89e, 0);
    pub const VPMACSDQH: Self = Self(0x89f, 0);
    pub const VPCMOV: Self = Self(0x8a2, 0);
    pub const VPPERM: Self = Self(0x8a3, 0);
    pub const VPMADCSSWD: Self = Self(0x8a6, 0);
    pub const VPMADCSWD: Self = Self(0x8b6, 0);
    pub const VPCOMB: Self = Self(0x8cc, 0);
    pub const VPCOMW: Self = Self(0x8cd, 0);
    pub const VPCOMD: Self = Self(0x8ce, 0);
    pub const VPCOMQ: Self = Self(0x8cf, 0);
    pub const VPCOMUB: Self = Self(0x8ec, 0);
    pub const VPCOMUW: Self = Self(0x8ed, 0);
    pub const VPCOMUD: Self = Self(0x8ee, 0);
    pub const VPCOMUQ: Self = Self(0x8ef, 0);
    pub const VFRCZPS: Self = Self(0x980, 0);
    pub const VFRCZPD: Self = Self(0x981, 0);
    pub const VFRCZSS: Self = Self(0x982, 0);
    pub const VFRCZSD: Self = Self(0x983, 0);
    pub const VPROTB: Self = Self(0x990, 0);
    pub const VPROTW: Self = Self(0x991, 0);
    pub const VPROTD: Self = Self(0x992, 0);
    pub const VPROTQ: Self = Self(0x993, 0);
    pub const VPSHLB: Self = Self(0x994, 0);
    pub const VPSHLW: Self = Self(0x995, 0);
    pub const VPSHLD: Self = Self(0x996, 0);
    pub const VPSHLQ: Self = Self(0x997, 0);
    pub const VPSHAB: Self = Self(0x998, 0);
    pub const VPSHAW: Self = Self(0x999, 0);
    pub const VPSHAD: Self = Self(0x99a, 0);
    pub const VPSHAQ: Self = Self(0x99b, 0);
    pub const VPHADDBW: Self = Self(0x9c1, 0);
    pub const VPHADDBD: Self = Self(0x9c2, 0);
    pub const VPHADDBQ: Self = Self(0x9c3, 0);
    pub const VPHADDWD: Self = Self(0x9c6, 0);
    pub const VPHADDWQ: Self = Self(0x9c7, 0);
    pub const VPHADDDQ: Self = Self(0x9cb, 0);
    pub const VPHADDUBW: Self = Self(0x9d1, 0);
    pub const VPHADDUBD: Self = Self(0x9d2, 0);
    pub const VPHADDUBQ: Self = Self(0x9d3, 0);
    pub const VPHADDUWD: Self = Self(0x9d6, 0);
    pub const VPHADDUWQ: Self = Self(0x9d7, 0);
    pub const VPHADDUDQ: Self = Self(0x9db, 0);
    pub const VPHSUBBW: Self = Self(0x9e1, 0);
    pub const VPHSUBWD: Self = Self(0x9e2, 0);
    pub const VPHSUBDQ: Self = Self(0x9e3, 0);

    fn name(self) -> Result<&'static str> {
        Ok(match self {
            Self::BEXTR => "bextr",
            Self::LWPINS => "lwpins",
            Self::LWPVAL => "lwpval",
            Self::BLCFILL => "blcfill",
            Self::BLSFILL => "blsfill",
            Self::BLCS => "blcs",
            Self::TZMSK => "tzmsk",
            Self::BLCIC => "blcic",
            Self::BLSIC => "blsic",
            Self::T1MSKC => "t1mskc",
            Self::BLCMSK => "blcmsk",
            Self::BLCI => "blci",
            Self::LLWPCB => "llwpcb",
            Self::SLWPCB => "slwpcb",
            Self::VPMACSSWW => "vpmacssww",
            Self::VPMACSSWD => "vpmacsswd",
            Self::VPMACSSDQL => "vpmacssdql",
            Self::VPMACSSDD => "vpmacssdd",
            Self::VPMACSSDQH => "vpmacssdqh",
            Self::VPMACSWW => "vpmacsww",
            Self::VPMACSWD => "vpmacswd",
            Self::VPMACSDQL => "vpmacsdql",
            Self::VPMACSDD => "vpmacsdd",
            Self::VPMACSDQH => "vpmacsdqh",
            Self::VPCMOV => "vpcmov",
            Self::VPPERM => "vpperm",
            Self::VPMADCSSWD => "vpmadcsswd",
            Self::VPMADCSWD => "vpmadcswd",
            Self::VPCOMB => "vpcomb",
            Self::VPCOMW => "vpcomw",
            Self::VPCOMD => "vpcomd",
            Self::VPCOMQ => "vpcomq",
            Self::VPCOMUB => "vpcomub",
            Self::VPCOMUW => "vpcomuw",
            Self::VPCOMUD => "vpcomud",
            Self::VPCOMUQ => "vpcomuq",
            Self::VFRCZPS => "vfrczps",
            Self::VFRCZPD => "vfrczpd",
            Self::VFRCZSS => "vfrczss",
            Self::VFRCZSD => "vfrczsd",
            Self::VPROTB => "vprotb",
            Self::VPROTW => "vprotw",
            Self::VPROTD => "vprotd",
            Self::VPROTQ => "vprotq",
            Self::VPSHLB => "vpshlb",
            Self::VPSHLW => "vpshlw",
            Self::VPSHLD => "vpshld",
            Self::VPSHLQ => "vpshlq",
            Self::VPSHAB => "vpshab",
            Self::VPSHAW => "vpshaw",
            Self::VPSHAD => "vpshad",
            Self::VPSHAQ => "vpshaq",
            Self::VPHADDBW => "vphaddbw",
            Self::VPHADDBD => "vphaddbd",
            Self::VPHADDBQ => "vphaddbq",
            Self::VPHADDWD => "vphaddwd",
            Self::VPHADDWQ => "vphaddwq",
            Self::VPHADDDQ => "vphadddq",
            Self::VPHADDUBW => "vphaddubw",
            Self::VPHADDUBD => "vphaddubd",
            Self::VPHADDUBQ => "vphaddubq",
            Self::VPHADDUWD => "vphadduwd",
            Self::VPHADDUWQ => "vphadduwq",
            Self::VPHADDUDQ => "vphaddudq",
            Self::VPHSUBBW => "vphsubbw",
            Self::VPHSUBWD => "vphsubwd",
            Self::VPHSUBDQ => "vphsubdq",
            _ => return Err(Error::Invalid),
        })
    }

    /// Select W from the memory operand position, using W=0 for vector
    /// register-only forms. Rotate counts can be immediate or vector.
    #[cfg(feature = "encode")]
    pub fn build(self, p: Profile, args: &[Operand<'_>]) -> Result<Instruction<'static>> {
        let Some(&Operand::Reg(id)) = args.first() else {
            return Err(Error::Operand);
        };
        let size = (Register::from_id(id)?.bits() / 8) as u8;
        let mut op = self.0;
        let mut group = self.1;
        match (op, args.last()) {
            (0x990..=0x993, Some(Operand::Imm(_) | Operand::Signed(_))) => op = 0x8c0 | (op & 3),
            (0x990..=0x99b | 0x8a2 | 0x8a3, Some(Operand::Mem(_))) => group = 1,
            _ => {}
        }
        construct::make(p, op, group, size, 0, args)
    }
}

pub(super) fn form(op: u16, g: u8, size: u8, subop: u8) -> Result<Form> {
    use Slot::*;
    if subop != 0 {
        // XOP never sets this field. Only a malformed form ID can reach here.
        return Err(Error::Operand);
    }
    let (kind, slots) = if scalar(op) {
        if !matches!(size, 4 | 8) {
            return Err(Error::Invalid);
        }
        let slots = match op {
            0x810 => [Reg(size), Rm(size), Unsigned(4)],
            0x812 => [VSource, Rm(4), Unsigned(4)],
            0x912 => [Rm(size), Empty, Empty],
            _ => [VSource, Rm(size), Empty],
        };
        (Xop(op, g), slots)
    } else {
        if size != 16 && !(size == 32 && matches!(op, 0x8a2 | 0x980 | 0x981)) {
            return Err(Error::Invalid);
        }
        if g != 0 && !(g == 1 && matches!(op, 0x8a2 | 0x8a3 | 0x990..=0x99b)) {
            return Err(Error::Invalid);
        }
        let mut kind = Xop(op, 0);
        let slots = match op {
            0x8c0..=0x8c3 => {
                kind = Xop(0x990 | (op & 3), 0);
                [Reg(size), Rm(size), Unsigned(1)]
            }
            0x990..=0x99b if g == 0 => [Reg(size), Rm(size), VSource],
            0x800..=0x8ff | 0x990..=0x99b => [Reg(size), VSource, Rm(size)],
            _ => [Reg(size), Rm(size), Empty],
        };
        (kind, slots)
    };
    Ok(Form {
        op,
        g,
        size,
        subop,
        name: kind.name()?,
        slots,
    })
}

pub(super) fn effects(i: &Instruction<'_>, op: u16, g: u8) -> Effects {
    let mut e = Effects::default();
    match op {
        0x912 if g == 0 => e.reads = 1,
        0x912 => e.writes = 1,
        0x812 => {
            e.reads = 7;
            if g == 0 {
                e.written = CF;
            }
        }
        0x901 | 0x902 => {
            e.reads = 2;
            e.writes = 1;
            e.written = CF | SF | ZF;
            e.cleared = OF;
            e.undefined = AF | PF;
        }
        0x810 => {
            e.reads = 6;
            e.writes = 1;
            e.written = ZF;
            e.cleared = CF | OF;
            e.undefined = SF | AF | PF;
        }
        _ => {
            e.reads = ((1u8 << i.operands().len()) - 1) & !1;
            e.writes = 1;
        }
    }
    e
}
