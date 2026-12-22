//! Standard SPECIAL3 and microMIPS POOL32C use different register orders.
//! Keep the width, profile, operand and effect rules shared.
use super::*;

/// One-register linked loads and conditional stores. LLE and SCE use EVA.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reservation {
    /// Load linked word (`LL`).
    Ll,
    /// Store conditional word (`SC`).
    Sc,
    /// Load linked doubleword (`LLD`).
    Lld,
    /// Store conditional doubleword (`SCD`).
    Scd,
    /// Load linked word EVA (`LLE`).
    Lle,
    /// Store conditional word EVA (`SCE`).
    Sce,
}

/// Release 6 linked loads and conditional stores with two data registers.
/// The first register is the less significant half in either byte order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PairedReservation {
    /// Load linked word paired (`LLWP`).
    Llwp,
    /// Store conditional word paired (`SCWP`).
    Scwp,
    /// Load linked doubleword paired (`LLDP`).
    Lldp,
    /// Store conditional doubleword paired (`SCDP`).
    Scdp,
    /// Load linked word paired EVA (`LLWPE`).
    Llwpe,
    /// Store conditional word paired EVA (`SCWPE`).
    Scwpe,
}

use PairedReservation::*;
use Reservation::*;

#[derive(Clone, Copy)]
enum Form {
    Single(Reservation),
    Pair(PairedReservation),
}
use Form::*;

const SPECIAL3: u32 = 31 << 26;
const POOL32C: u32 = 24 << 26;

impl Form {
    fn paired(self) -> bool {
        matches!(self, Pair(_))
    }
    fn eva(self) -> bool {
        matches!(self, Single(Lle | Sce) | Pair(Llwpe | Scwpe))
    }
    fn double(self) -> bool {
        matches!(self, Single(Lld | Scd) | Pair(Lldp | Scdp))
    }
    fn load(self) -> bool {
        matches!(self, Single(Ll | Lld | Lle) | Pair(Llwp | Lldp | Llwpe))
    }
    fn width(self) -> u16 {
        let bits = if self.double() { 64 } else { 32 };
        if self.paired() { bits * 2 } else { bits }
    }
    fn offset_bits(self, p: Profile) -> u32 {
        if self.paired() {
            0
        } else if self.eva() || p.options & R6 != 0 {
            9
        } else if p.options & MICROMIPS != 0 {
            12
        } else {
            16
        }
    }
    fn recipe(self, p: Profile) -> (&'static str, u32) {
        // The pre-R6 standard opcode is used only for the four legacy
        // single-register forms. All EVA offsets are signed nine-bit fields.
        let (name, standard, micro, legacy) = match self {
            Single(Ll) => ("ll", 0x36, 0x3000, 48),
            Single(Sc) => ("sc", 0x26, 0xb000, 56),
            Single(Lld) => ("lld", 0x37, 0x7000, 52),
            Single(Scd) => ("scd", 0x27, 0xf000, 60),
            Single(Lle) => ("lle", 0x2e, 0x6c00, 0),
            Single(Sce) => ("sce", 0x1e, 0xac00, 0),
            Pair(Llwp) => ("llwp", 0x76, 0x1000, 0),
            Pair(Scwp) => ("scwp", 0x66, 0x9000, 0),
            Pair(Lldp) => ("lldp", 0x77, 0x5000, 0),
            Pair(Scdp) => ("scdp", 0x67, 0xd000, 0),
            Pair(Llwpe) => ("llwpe", 0x6e, 0x6400, 0),
            Pair(Scwpe) => ("scwpe", 0x5e, 0xa000, 0),
        };
        let code = if p.options & MICROMIPS != 0 {
            POOL32C | micro
        } else if legacy != 0 && p.options & R6 == 0 {
            legacy << 26
        } else {
            SPECIAL3 | standard
        };
        (name, code)
    }
    fn decode(self, i: &mut Instruction<'_>, word: u32) -> Result<()> {
        let p = i.profile;
        if self.double() && p.mode != 64 || self.paired() && p.options & R6 == 0 {
            return Err(Error::Unsupported);
        }
        let (name, code) = self.recipe(p);
        let (rt, base, rd, shift) = if p.options & MICROMIPS != 0 {
            (g(word >> 21), word >> 16, g(word >> 4), 0)
        } else {
            (
                g(word >> 16),
                word >> 21,
                g(word >> 11),
                if code >> 26 == 31 { 7 } else { 0 },
            )
        };
        let bits = self.offset_bits(p);
        let memory = Mem(Memory {
            base: (base & 31) as u16,
            width: self.width(),
            displacement: if bits == 0 {
                0
            } else {
                sign(word >> shift, bits)
            },
            ..Memory::default()
        });
        i.available =
            !(self.paired() && p.options & XNP != 0 || self.eva() && p.options & EVA == 0);
        i.modifiers |= RESERVATION;
        if !self.load() {
            i.modifiers |= CONDITIONAL_WRITE;
        }
        match (self.paired(), self.load()) {
            (false, true) => set(i, code, name, &[rt, memory], 2, 1),
            (false, false) => set(i, code, name, &[rt, memory], 1, 3),
            (true, true) => {
                if rt == rd && rt != Reg(0) {
                    i.modifiers |= PAIR_UNPREDICTABLE;
                }
                set(i, code, name, &[rt, rd, memory], 4, 3)
            }
            // Both data registers are read. Only rt receives the outcome.
            (true, false) => set(i, code, name, &[rt, rd, memory], 3, 5),
        }
        Ok(())
    }
}

fn standard_form(p: Profile, word: u32) -> Result<Form> {
    let r6 = p.options & R6 != 0;
    Ok(match word >> 26 {
        48 if !r6 => Single(Ll),
        56 if !r6 => Single(Sc),
        52 if !r6 => Single(Lld),
        60 if !r6 => Single(Scd),
        31 => match word & 127 {
            0x2e => Single(Lle),
            0x1e => Single(Sce),
            0x36 if r6 => Single(Ll),
            0x26 if r6 => Single(Sc),
            0x37 if r6 => Single(Lld),
            0x27 if r6 => Single(Scd),
            // Bit 6 selects paired data. Bits 10..7 must be zero.
            _ if r6 => Pair(match word & 0x7ff {
                0x76 => Llwp,
                0x66 => Scwp,
                0x77 => Lldp,
                0x67 => Scdp,
                0x6e => Llwpe,
                0x5e => Scwpe,
                _ => return Err(Error::Unsupported),
            }),
            _ => return Err(Error::Unsupported),
        },
        _ => return Err(Error::Unsupported),
    })
}

fn micro_form(p: Profile, word: u32) -> Result<Form> {
    let r6 = p.options & R6 != 0;
    // R6 reserves the upper three offset bits of the original LL/SC.
    // Their paired forms reuse the old right-merge opcode slots.
    let selector = match word & 0xfe00 {
        eva @ (0x6c00 | 0xac00) => eva,
        _ if !r6 => word & 0xf000,
        other => other,
    };
    Ok(match selector {
        0x6c00 => Single(Lle),
        0xac00 => Single(Sce),
        0x3000 => Single(Ll),
        0xb000 => Single(Sc),
        0x7000 => Single(Lld),
        0xf000 => Single(Scd),
        // rd occupies bits 8..4, including for the two EVA selectors.
        _ if r6 && word & 15 == 0 => Pair(match selector {
            0x1000 => Llwp,
            0x9000 => Scwp,
            0x5000 => Lldp,
            0xd000 => Scdp,
            0x6400 => Llwpe,
            0xa000 => Scwpe,
            _ => return Err(Error::Unsupported),
        }),
        _ => return Err(Error::Unsupported),
    })
}

pub(super) fn standard(i: &mut Instruction<'_>, word: u32) -> Result<()> {
    standard_form(i.profile, word)?.decode(i, word)
}

pub(super) fn micro(i: &mut Instruction<'_>, word: u32) -> Result<()> {
    micro_form(i.profile, word)?.decode(i, word)
}

#[cfg(feature = "encode")]
pub(super) fn micro_code(p: Profile, code: u32) -> bool {
    micro_form(p, code).is_ok()
}

#[cfg(feature = "encode")]
pub(super) fn check_encoding(i: &Instruction<'_>) -> Result<()> {
    if !i.available {
        Err(Error::Profile)
    } else if i.modifiers & (PAIR_UNPREDICTABLE | UNPREDICTABLE) != 0 {
        Err(Error::Operand)
    } else {
        Ok(())
    }
}

#[cfg(feature = "encode")]
pub(super) fn encode(i: &Instruction<'_>) -> Result<u32> {
    use encoder::{r, signed};
    let p = i.profile;
    let micro = p.options & MICROMIPS != 0;
    let form = if micro {
        micro_form(p, i.code)?
    } else {
        standard_form(p, i.code)?
    };
    let [a, b, c, ..] = i.operands;
    let rt = r(a)?;
    let Mem(m) = (if form.paired() { c } else { b }) else {
        return Err(Error::Operand);
    };
    let base = r(Reg(m.base))?;
    let fields = if micro {
        rt << 21 | base << 16
    } else {
        base << 21 | rt << 16
    };
    let extra = if form.paired() {
        if m.displacement != 0 {
            return Err(Error::Operand);
        }
        r(b)? << if micro { 4 } else { 11 }
    } else {
        let offset = signed(m.displacement, form.offset_bits(p))?;
        if i.code >> 26 == 31 {
            offset << 7
        } else {
            offset
        }
    };
    Ok(i.code | fields | extra)
}

#[cfg(feature = "asm")]
fn build(
    p: Profile,
    ip: u64,
    form: Form,
    rt: u8,
    rd: u8,
    base: u8,
    offset: i16,
) -> Result<Instruction<'static>> {
    check(p, ip)?;
    if form.paired() && p.options & R6 == 0 {
        return Err(Error::Unsupported);
    }
    let code = form.recipe(p).1;
    let mem = Mem(Memory {
        base: base.into(),
        displacement: offset.into(),
        width: form.width(),
        ..Memory::default()
    });
    let rt = Reg(rt.into());
    let regs = [rt, Reg(rd.into()), mem];
    let single = [rt, mem];
    let args: &[_] = if form.paired() { &regs } else { &single };
    if p.options & MICROMIPS != 0 {
        micro::from_code(p, ip, code, args)
    } else {
        standard_from_code(p, ip, code, args)
    }
}

/// Construct a linked load or conditional store in standard or microMIPS
/// encoding. The signed byte offset has 16 bits in the pre-R6 standard
/// encoding, 12 in pre-R6 microMIPS and 9 for Release 6 or EVA.
#[cfg(feature = "asm")]
pub fn reservation(
    p: Profile,
    ip: u64,
    op: Reservation,
    rt: u8,
    base: u8,
    offset: i16,
) -> Result<Instruction<'static>> {
    if p.options & MIPS16E2 != 0 {
        use crate::mips16::e2;
        let f = match op {
            Reservation::Ll => e2::Form::Ll,
            Reservation::Sc => e2::Form::Sc,
            _ => return Err(Error::Unsupported),
        };
        return e2::assemble(
            p,
            ip,
            f,
            &[
                Reg(rt.into()),
                Mem(Memory {
                    base: base.into(),
                    width: 32,
                    displacement: offset.into(),
                    ..Default::default()
                }),
            ],
        );
    }
    build(p, ip, Single(op), rt, 0, base, offset)
}

/// Construct a Release 6 paired reservation. The effective address is
/// exactly `GPR[base]`. Conditional stores return success in rt. A paired
/// load permits equal destinations only when they are both register zero.
#[cfg(feature = "asm")]
pub fn paired_reservation(
    p: Profile,
    ip: u64,
    op: PairedReservation,
    rt: u8,
    rd: u8,
    base: u8,
) -> Result<Instruction<'static>> {
    build(p, ip, Pair(op), rt, rd, base, 0)
}
