//! Power ISA 3.1C Book I pp. 36–42, 45, 94–95, 120 and 132.
//! Book II pp. 1037, 1041 and Book III pp. 1053, 1084–1087.
use super::*;

/// Selected state beyond GPR, CR and memory accesses in this catalog.
/// A set bit denotes a potential access to at least one field.
/// Interrupt handler side effects and runtime privilege checks are excluded.
pub mod special {
    /// Target Address Register (`TAR`).
    pub const TAR: u32 = 1;
    /// Link Register (`LR`).
    pub const LR: u32 = 1 << 1;
    /// Count Register (`CTR`).
    pub const CTR: u32 = 1 << 2;
    /// Machine State Register (`MSR`).
    pub const MSR: u32 = 1 << 3;
    /// Save/Restore Register 0 (`SRR0`).
    pub const SRR0: u32 = 1 << 4;
    /// Save/Restore Register 1 (`SRR1`).
    pub const SRR1: u32 = 1 << 5;
    /// Event-Based Branch Return Register (`EBBRR`).
    pub const EBBRR: u32 = 1 << 6;
    /// Branch Event Status and Control Register (`BESCR`).
    pub const BESCR: u32 = 1 << 7;
    /// Branch History Rolling Buffer (`BHRB`).
    pub const BHRB: u32 = 1 << 8;
    /// Hash Key Register (`HASHKEYR`).
    pub const HASHKEYR: u32 = 1 << 9;
}

pub(crate) const PNOP: u32 = 0x0700_0000;
const TDI: u32 = 2 << 26;
const TWI: u32 = 3 << 26;
const SCV: u32 = 17 << 26 | 1;
const SC: u32 = 17 << 26 | 2;
const BCTAR: u32 = 19 << 26 | 560 << 1;
const BCTARL: u32 = BCTAR | 1;
const RFEBB: u32 = 19 << 26 | 146 << 1;
const TW: u32 = 31 << 26 | 4 << 1;
const TD: u32 = 31 << 26 | 68 << 1;
const MFBHRBE: u32 = 31 << 26 | 302 << 1;
const CLRBHRB: u32 = 31 << 26 | 430 << 1;
pub(super) const HASHST: u32 = 31 << 26 | 722 << 1;
pub(super) const HASHCHK: u32 = 31 << 26 | 754 << 1;

pub(super) const CODES: [u32; 14] = [
    TDI, TWI, SCV, SC, BCTAR, BCTARL, RFEBB, TW, TD, MFBHRBE, CLRBHRB, HASHST, HASHCHK, PNOP,
];

pub(super) fn form(w: u32) -> Option<Form> {
    let code = match w >> 26 {
        1 if w == PNOP => PNOP,
        2 | 3 => w & 0xfc00_0000,
        17 => w & 0xfc00_0003,
        19 if w & 0x7fe == 560 << 1 => w & 0xfc00_07ff,
        19 | 31 => w & 0xfc00_07fe,
        _ => return None,
    };
    let (name, fields, base): (_, &'static [Field], _) = match code {
        TDI => ("tdi", &[Uns(21, 5), Gpr(16), Si], PPC64),
        TWI => ("twi", &[Uns(21, 5), Gpr(16), Si], PPC32),
        SCV => ("scv", &[Uns(5, 7)], P9),
        SC => ("sc", &[Uns(5, 7)], PPC32),
        BCTAR | BCTARL => (
            if code == BCTAR { "bctar" } else { "bctarl" },
            &[Uns(21, 5), Uns(16, 5), Uns(11, 2)],
            P8,
        ),
        RFEBB => ("rfebb", &[Uns(11, 1)], P8),
        TW => ("tw", &[Uns(21, 5), Gpr(16), Gpr(11)], PPC32),
        TD => ("td", &[Uns(21, 5), Gpr(16), Gpr(11)], PPC64),
        MFBHRBE => ("mfbhrbe", &[Gpr(21), Uns(11, 10)], P8),
        CLRBHRB => ("clrbhrb", &[], P8),
        HASHST => ("hashst", &[Gpr(11), HashMem], P10),
        HASHCHK => ("hashchk", &[Gpr(11), HashMem], P10),
        PNOP => ("pnop", &[Suffix], P10),
        _ => return None,
    };
    Some(Form {
        code,
        name,
        fields,
        base,
        family: Family::Control,
    })
}

pub(super) fn permitted(code: u32, w: u32) -> bool {
    match code {
        SC => w >> 5 & 127 <= 2,
        PNOP => suffix_allowed(w),
        _ => true,
    }
}

// PNOP's suffix is a payload. A Branch, System Linkage, RFEBB, MTMSR[D]
// with L=0 or Service Processor Attention word cannot be that payload.
fn suffix_allowed(w: u32) -> bool {
    let x = w >> 1 & 1023;
    !match w >> 26 {
        0 => x == 256,
        16 | 18 => true,
        17 => matches!(w & 3, 1 | 2),
        19 => matches!(x, 16 | 528 | 560 | 18 | 82 | 146 | 274 | 306),
        31 => matches!(x, 146 | 178) && w & 0x10000 == 0,
        _ => false,
    }
}

fn unconditional_trap(to: u64) -> bool {
    // All signed outcomes or all unsigned outcomes cover the entire
    // comparison domain. Each group includes equality.
    to & 28 == 28 || to & 7 == 7
}

pub(super) fn apply(i: &mut Instruction<'_>, w: u32) {
    match i.code {
        TW | TD | TWI | TDI => {
            i.effects.reads = if matches!(i.code, TW | TD) { 6 } else { 2 };
            if w >> 21 & 31 != 0 {
                i.flow = Flow::Trap;
            }
        }
        SC | SCV => {
            i.flow = Flow::Trap;
            if i.code == SCV {
                i.modifiers |= WRITE_LR | WRITE_CTR;
            }
        }
        RFEBB => i.flow = Flow::Return,
        MFBHRBE => i.effects.writes = 1,
        HASHST => {
            i.effects.reads = 1;
            i.effects.writes = 2;
        }
        HASHCHK => i.effects.reads = 3,
        BCTAR | BCTARL => classic::apply_branch(i, w),
        _ => {}
    }
}

pub(super) fn details(i: &Instruction<'_>, m: &mut Info) -> Option<()> {
    use special::*;
    match i.code {
        TW | TD | TWI | TDI => {
            let Imm(to) = i.operands[0] else { return None };
            m.conditional_trap = to != 0 && !unconditional_trap(to);
        }
        SC | SCV => {
            m.special_read = MSR;
            m.special_written = MSR | if i.code == SC { SRR0 | SRR1 } else { CTR | LR };
            if i.code == SCV {
                // Book III p.1085 leaves architectural bits 33..36 and
                // 42..47 of the saved count register undefined.
                m.ctr_undefined = 0x783f_0000;
            }
        }
        RFEBB => {
            m.special_read = EBBRR | BESCR | MSR;
            m.special_written = BESCR | MSR;
        }
        MFBHRBE => m.special_read = BHRB,
        CLRBHRB => m.special_written = BHRB,
        HASHST | HASHCHK => {
            m.special_read = HASHKEYR;
            m.conditional_trap = i.code == HASHCHK;
        }
        BCTAR | BCTARL => {
            let [Imm(bo), ..] = i.operands else {
                return None;
            };
            m.special_read = TAR;
            if bo & 4 == 0 {
                m.special_read |= CTR;
                m.special_written |= CTR;
            }
            if i.code == BCTARL {
                m.special_written |= LR;
            }
            m.reserved_hint = classic::branch_info(i)?.reserved_hint;
        }
        _ => {}
    }
    Some(())
}
