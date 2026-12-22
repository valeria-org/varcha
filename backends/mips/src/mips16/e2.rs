//! MIPS16e2, MD01172 revision 01.00. These forms always occupy two
//! halfwords. The first is EXTEND, including for the operand-free forms.
use super::{
    CONDITIONAL_WRITE, Error, Instruction, MIPS16E2, MIPS16E2_MT, Memory, Profile, RESERVATION,
    Result, check, compact_g, set, sign,
};
#[cfg(feature = "asm")]
use varcha_core::Operand;
use varcha_core::Operand::{Imm, Index, Mem, Reg, Signed};
#[cfg(feature = "encode")]
mod encode;
#[cfg(feature = "encode")]
pub(super) use encode::pack;
#[cfg(feature = "info")]
mod info;
#[cfg(feature = "info")]
pub(super) use info::access;
#[cfg(feature = "info")]
pub use info::{AddressUse, Barrier, Condition, Control, Detail, Merge, Reservation, detail};

/// The encoding with every variable field cleared. Zero sources, omitted
/// destinations and register forms have separate identities.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Form {
    /// MIPS16e2 `AddiuGp` instruction template.
    AddiuGp = 0xf0000020,
    /// MIPS16e2 `Lui` instruction template.
    Lui = 0xf0006820,
    /// MIPS16e2 `Ori` instruction template.
    Ori = 0xf0006840,
    /// MIPS16e2 `Andi` instruction template.
    Andi = 0xf0006860,
    /// MIPS16e2 `Xori` instruction template.
    Xori = 0xf0006880,
    /// MIPS16e2 `LwGp` instruction template.
    LwGp = 0xf0009020,
    /// MIPS16e2 `LhGp` instruction template.
    LhGp = 0xf0009040,
    /// MIPS16e2 `LbGp` instruction template.
    LbGp = 0xf0009060,
    /// MIPS16e2 `LhuGp` instruction template.
    LhuGp = 0xf0009080,
    /// MIPS16e2 `LbuGp` instruction template.
    LbuGp = 0xf00090a0,
    /// MIPS16e2 `SwGp` instruction template.
    SwGp = 0xf000d020,
    /// MIPS16e2 `ShGp` instruction template.
    ShGp = 0xf000d040,
    /// MIPS16e2 `SbGp` instruction template.
    SbGp = 0xf000d060,
    /// MIPS16e2 `Ll` instruction template.
    Ll = 0xf00090c0,
    /// MIPS16e2 `Lwl` instruction template.
    Lwl = 0xf00090e0,
    /// MIPS16e2 `Lwr` instruction template.
    Lwr = 0xf01090e0,
    /// MIPS16e2 `Sc` instruction template.
    Sc = 0xf000d0c0,
    /// MIPS16e2 `Swl` instruction template.
    Swl = 0xf000d0e0,
    /// MIPS16e2 `Swr` instruction template.
    Swr = 0xf010d0e0,
    /// MIPS16e2 `Pref` instruction template.
    Pref = 0xf000d080,
    /// MIPS16e2 `Cache` instruction template.
    Cache = 0xf000d0a0,
    /// MIPS16e2 `Ext` instruction template.
    Ext = 0xf0203008,
    /// MIPS16e2 `Ins` instruction template.
    Ins = 0xf0203004,
    /// MIPS16e2 `InsZero` instruction template.
    InsZero = 0xf0003004,
    /// MIPS16e2 `Movn` instruction template.
    Movn = 0xf020300a,
    /// MIPS16e2 `MovnZero` instruction template.
    MovnZero = 0xf000300a,
    /// MIPS16e2 `Movz` instruction template.
    Movz = 0xf0203006,
    /// MIPS16e2 `MovzZero` instruction template.
    MovzZero = 0xf0003006,
    /// MIPS16e2 `Movtn` instruction template.
    Movtn = 0xf020301a,
    /// MIPS16e2 `MovtnZero` instruction template.
    MovtnZero = 0xf000301a,
    /// MIPS16e2 `Movtz` instruction template.
    Movtz = 0xf0203016,
    /// MIPS16e2 `MovtzZero` instruction template.
    MovtzZero = 0xf0003016,
    /// MIPS16e2 `Ehb` instruction template.
    Ehb = 0xf0c03010,
    /// MIPS16e2 `Pause` instruction template.
    Pause = 0xf1403018,
    /// MIPS16e2 `Sync` instruction template.
    Sync = 0xf0003014,
    /// MIPS16e2 `Rdhwr` instruction template.
    Rdhwr = 0xf000300c,
    /// MIPS16e2 `Mfc0` instruction template.
    Mfc0 = 0xf0006700,
    /// MIPS16e2 `Mtc0` instruction template.
    Mtc0 = 0xf0016700,
    /// MIPS16e2 `Di` instruction template.
    Di = 0xf006670c,
    /// MIPS16e2 `DiReg` instruction template.
    DiReg = 0xf002670c,
    /// MIPS16e2 `Ei` instruction template.
    Ei = 0xf007670c,
    /// MIPS16e2 `EiReg` instruction template.
    EiReg = 0xf003670c,
    /// MIPS16e2 `Dmt` instruction template.
    Dmt = 0xf0266701,
    /// MIPS16e2 `DmtReg` instruction template.
    DmtReg = 0xf0226701,
    /// MIPS16e2 `Emt` instruction template.
    Emt = 0xf0276701,
    /// MIPS16e2 `EmtReg` instruction template.
    EmtReg = 0xf0236701,
    /// MIPS16e2 `Dvpe` instruction template.
    Dvpe = 0xf0266700,
    /// MIPS16e2 `DvpeReg` instruction template.
    DvpeReg = 0xf0226700,
    /// MIPS16e2 `Evpe` instruction template.
    Evpe = 0xf0276700,
    /// MIPS16e2 `EvpeReg` instruction template.
    EvpeReg = 0xf0236700,
}

use Form::*;

impl Form {
    /// Every MIPS16e2 instruction template.
    pub const ALL: &'static [Self] = &[
        AddiuGp, Lui, Ori, Andi, Xori, LwGp, LhGp, LbGp, LhuGp, LbuGp, SwGp, ShGp, SbGp, Ll, Lwl,
        Lwr, Sc, Swl, Swr, Pref, Cache, Ext, Ins, InsZero, Movn, MovnZero, Movz, MovzZero, Movtn,
        MovtnZero, Movtz, MovtzZero, Ehb, Pause, Sync, Rdhwr, Mfc0, Mtc0, Di, DiReg, Ei, EiReg,
        Dmt, DmtReg, Emt, EmtReg, Dvpe, DvpeReg, Evpe, EvpeReg,
    ];

    /// Recover the MIPS16e2 template matching `code`.
    pub fn from_code(code: u32) -> Option<Self> {
        classify(code).filter(|f| f.code() == code)
    }
    /// Return the form ID for this template.
    pub const fn code(self) -> u32 {
        self as u32
    }
    /// Return whether this template requires [`crate::MIPS16E2_MT`].
    pub const fn requires_mt(self) -> bool {
        matches!(
            self,
            Dmt | DmtReg | Emt | EmtReg | Dvpe | DvpeReg | Evpe | EvpeReg
        )
    }
    /// Return the canonical lowercase mnemonic for this template.
    pub const fn name(self) -> &'static str {
        match self {
            AddiuGp => "addiu",
            Lui => "lui",
            Ori => "ori",
            Andi => "andi",
            Xori => "xori",
            LwGp => "lw",
            LhGp => "lh",
            LbGp => "lb",
            LhuGp => "lhu",
            LbuGp => "lbu",
            SwGp => "sw",
            ShGp => "sh",
            SbGp => "sb",
            Ll => "ll",
            Lwl => "lwl",
            Lwr => "lwr",
            Sc => "sc",
            Swl => "swl",
            Swr => "swr",
            Pref => "pref",
            Cache => "cache",
            Ext => "ext",
            Ins | InsZero => "ins",
            Movn | MovnZero => "movn",
            Movz | MovzZero => "movz",
            Movtn | MovtnZero => "movtn",
            Movtz | MovtzZero => "movtz",
            Ehb => "ehb",
            Pause => "pause",
            Sync => "sync",
            Rdhwr => "rdhwr",
            Mfc0 => "mfc0",
            Mtc0 => "mtc0",
            Di | DiReg => "di",
            Ei | EiReg => "ei",
            Dmt | DmtReg => "dmt",
            Emt | EmtReg => "emt",
            Dvpe | DvpeReg => "dvpe",
            Evpe | EvpeReg => "evpe",
        }
    }

    fn width(self) -> u16 {
        match self {
            LbGp | LbuGp | SbGp => 8,
            LhGp | LhuGp | ShGp => 16,
            LwGp | SwGp | Ll | Sc | Lwl | Lwr | Swl | Swr => 32,
            _ => 0,
        }
    }

    fn require(self, p: Profile) -> Result<()> {
        if p.options & MIPS16E2 == 0 || self.requires_mt() && p.options & MIPS16E2_MT == 0 {
            Err(Error::Unsupported)
        } else {
            Ok(())
        }
    }

    /// The form with zero variable fields, ready for inspection or editing.
    pub fn example(self, p: Profile, ip: u64) -> Result<Instruction<'static>> {
        check(p, ip)?;
        let mut i = Instruction::new(p, ip, &[], 0, "");
        i.advance = 4;
        unpack(&mut i, self.code(), self)?;
        Ok(i)
    }
}

/// Consult these masks before the original EXTEND suffix decoder. The
/// families reuse formerly reserved fields in ADDIUSP, SHIFT, MOVR32,
/// LI, LWSP and SWSP. Reject nonzero reserved fields before dispatch.
pub(super) fn classify(w: u32) -> Option<Form> {
    if w >> 27 != 30 {
        return None;
    }
    Some(match w & 0xf8e0 {
        0x0020 => AddiuGp,
        0x6820 => Lui,
        0x6840 => Ori,
        0x6860 => Andi,
        0x6880 => Xori,
        0x9020 => LwGp,
        0x9040 => LhGp,
        0x9060 => LbGp,
        0x9080 => LhuGp,
        0x90a0 => LbuGp,
        0xd020 => SwGp,
        0xd040 => ShGp,
        0xd060 => SbGp,
        0x90c0 if w & 0x06180000 == 0 => Ll,
        0xd0c0 if w & 0x06180000 == 0 => Sc,
        0x90e0 if w & 0x06080000 == 0 => {
            if w & 0x100000 == 0 {
                Lwl
            } else {
                Lwr
            }
        }
        0xd0e0 if w & 0x06080000 == 0 => {
            if w & 0x100000 == 0 {
                Swl
            } else {
                Swr
            }
        }
        0xd080 if w & 0x06000000 == 0 => Pref,
        0xd0a0 if w & 0x06000000 == 0 => Cache,
        _ if w & 0xf800 == 0x3000 => match w & 31 {
            8 if w & 0x200000 != 0 => Ext,
            4 if w & 0x200000 != 0 => Ins,
            4 if w & 0x700 == 0 => InsZero,
            10 if w & 0xfff8f81f == 0xf020300a => Movn,
            10 if w & 0xfffff81f == 0xf000300a => MovnZero,
            6 if w & 0xfff8f81f == 0xf0203006 => Movz,
            6 if w & 0xfffff81f == 0xf0003006 => MovzZero,
            26 if w & 0xfff8f8ff == 0xf020301a => Movtn,
            26 if w & 0xfffff8ff == 0xf000301a => MovtnZero,
            22 if w & 0xfff8f8ff == 0xf0203016 => Movtz,
            22 if w & 0xfffff8ff == 0xf0003016 => MovtzZero,
            16 if w == 0xf0c03010 => Ehb,
            24 if w == 0xf1403018 => Pause,
            20 if w & 0xf83fffff == 0xf0003014 => Sync,
            12 if w & 0xffe0ff1f == 0xf000300c => Rdhwr,
            _ => return None,
        },
        _ if w & 0xff00 == 0x6700 => match w & 0xffffff1f {
            0xf002670c => DiReg,
            0xf003670c => EiReg,
            0xf006670c if w & 0xe0 == 0 => Di,
            0xf007670c if w & 0xe0 == 0 => Ei,
            0xf0226701 => DmtReg,
            0xf0236701 => EmtReg,
            0xf0266701 if w & 0xe0 == 0 => Dmt,
            0xf0276701 if w & 0xe0 == 0 => Emt,
            0xf0226700 => DvpeReg,
            0xf0236700 => EvpeReg,
            0xf0266700 if w & 0xe0 == 0 => Dvpe,
            0xf0276700 if w & 0xe0 == 0 => Evpe,
            _ if w & 0xff1f0000 == 0xf0000000 => Mfc0,
            _ if w & 0xff1f0000 == 0xf0010000 => Mtc0,
            _ => return None,
        },
        _ => return None,
    })
}

pub(super) fn unpack(i: &mut Instruction<'_>, w: u32, f: Form) -> Result<()> {
    f.require(i.profile)?;
    let h = w >> 16;
    let x = compact_g(w >> 8);
    let y = compact_g(w >> 5);
    let z = compact_g(h);
    let imm = (h & 31) << 11 | h & 0x7e0 | w & 31;
    let offset = sign(h & 0x1e0 | w & 31, 9);
    let emit = |i: &mut Instruction<'_>, ops: &[varcha_core::Operand<'static>], r, u| {
        set(i, f.code(), f.name(), ops, r, u)
    };
    match f {
        AddiuGp => emit(i, &[x, Reg(28), Signed(sign(imm, 16))], 2, 1),
        Lui | Andi | Ori | Xori => emit(i, &[x, Imm(imm.into())], u8::from(f != Lui), 1),
        LbGp | LbuGp | LhGp | LhuGp | LwGp | SbGp | ShGp | SwGp | Ll | Sc | Lwl | Lwr | Swl
        | Swr | Pref | Cache => {
            let (reg, base, displacement) = match f {
                Pref | Cache => (Imm((h & 31).into()), x, offset),
                Ll | Sc | Lwl | Lwr | Swl | Swr => (x, z, offset),
                _ => (x, Reg(28), sign(imm, 16)),
            };
            let Reg(base) = base else { unreachable!() };
            let mem = Mem(Memory {
                base,
                displacement,
                width: f.width(),
                ..Default::default()
            });
            let (reads, writes) = match f {
                SwGp | ShGp | SbGp | Swl | Swr => (1, 2),
                Lwl | Lwr => (3, 1),
                Pref | Cache => (2, 0),
                Ll => {
                    i.modifiers |= RESERVATION;
                    (2, 1)
                }
                Sc => {
                    i.modifiers |= RESERVATION | CONDITIONAL_WRITE;
                    (1, 3)
                }
                _ => (2, 1),
            };
            emit(i, &[reg, mem], reads, writes);
        }
        Ext | Ins | InsZero => {
            let pos = h >> 6 & 31;
            let end = h & 31;
            let size = if f == Ext {
                end + 1
            } else {
                (end + 1).checked_sub(pos).ok_or(Error::Invalid)?
            };
            if size == 0 || pos + size > 32 {
                return Err(Error::Invalid);
            }
            let src = if f == InsZero { Reg(0) } else { x };
            let reads = if f == Ext || size == 32 { 2 } else { 3 };
            emit(i, &[y, src, Imm(pos.into()), Imm(size.into())], reads, 1);
        }
        Movn | MovnZero | Movz | MovzZero | Movtn | MovtnZero | Movtz | MovtzZero => {
            i.modifiers |= CONDITIONAL_WRITE;
            let src = if h & 32 == 0 { Reg(0) } else { z };
            if matches!(f, Movn | MovnZero | Movz | MovzZero) {
                emit(i, &[x, src, y], 6, 1);
            } else {
                emit(i, &[x, src], 2, 1);
            }
        }
        Ehb | Pause | Di | Ei | Dmt | Emt | Dvpe | Evpe => emit(i, &[], 0, 0),
        Sync => emit(i, &[Imm((h >> 6 & 31).into())], 0, 0),
        Rdhwr => emit(i, &[y, Index(h & 31)], 2, 1),
        Mfc0 | Mtc0 => {
            let (r, u) = if f == Mtc0 { (1, 2) } else { (2, 1) };
            emit(i, &[y, Index(w & 31), Imm((h >> 5 & 7).into())], r, u);
        }
        DiReg | EiReg | DmtReg | EmtReg | DvpeReg | EvpeReg => emit(i, &[y], 0, 1),
    }
    Ok(())
}

/// Build a specific MIPS16e2 instruction with its architectural operands.
#[cfg(feature = "asm")]
pub fn assemble(
    p: Profile,
    ip: u64,
    form: Form,
    args: &[Operand<'_>],
) -> Result<Instruction<'static>> {
    super::from_code(p, ip, form.code(), args)
}
