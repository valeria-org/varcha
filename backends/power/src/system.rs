//! Static forms and access requirements for classic Book II/III control,
//! transfer and storage instructions. No execution context is assumed.
use super::*;
use fields::Field::{self, Gpr, HashMem, Indexed, Uns};
mod effects;
mod spr;
pub use effects::{Info, info, special};
pub use spr::{Spr, sprs};

/// Architectural access class. Conditional classes depend on runtime state.
/// Problem state is the least restrictive class. Facilities can have
/// additional enable checks in any class.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Privilege {
    /// Unprivileged problem-state instruction.
    Problem = 1,
    /// Privileged supervisor-state instruction.
    Supervisor = 2,
    /// Hypervisor-state instruction.
    Hypervisor = 3,
    /// Ultravisor-state instruction.
    Ultravisor = 4,
    /// Requires supervisor or hypervisor state depending on operands/context.
    SupervisorOrHypervisor = 5,
    /// Requires hypervisor or ultravisor state depending on operands/context.
    HypervisorOrUltravisor = 6,
}

/// Bitmasks describing fixed and operand fields of a system instruction.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Encoding {
    /// Mask of fixed opcode bits in the 32-bit word.
    pub fixed_mask: u32,
    /// Expected value of bits selected by `fixed_mask`.
    pub fixed_bits: u32,
    /// Per-operand field bitmasks.
    pub operand_masks: [u32; 5],
}

/// Exact instruction identity. SPR numbers are operands and have a
/// separate direction-sensitive catalog.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Op {
    code: u32,
    name: &'static str,
    base: Profile,
    fields: &'static [Field],
    privilege: Privilege,
}

const P8: Profile = PPC64.with_options(POWER8);
const P9: Profile = PPC64.with_options(POWER9);
const P10: Profile = PPC64.with_options(POWER10);
const RT: Field = Gpr(21);
const RB: Field = Gpr(11);
const L: Field = Uns(16, 1);
const BLOCK: Field = Indexed(0);
const AREA: Field = Indexed(1024);
const TLB: &[Field] = &[RB, RT, Uns(18, 2), Uns(17, 1), L];

const fn x(xo: u32) -> u32 {
    31 << 26 | xo << 1
}
const fn xl(xo: u32) -> u32 {
    19 << 26 | xo << 1
}
const RFID: u32 = xl(18);
const RFSCV: u32 = xl(82);
const HRFID: u32 = xl(274);
const URFID: u32 = xl(306);
const STOP: u32 = xl(370);
const ICBT: u32 = x(22);
const WAIT: u32 = x(30);
const DCBST: u32 = x(54);
const MSGSNDU: u32 = x(78);
const DCBF: u32 = x(86);
const MFMSR: u32 = x(83);
const MSGCLRU: u32 = x(110);
const MSGSNDP: u32 = x(142);
const MTMSR: u32 = x(146);
const MSGCLRP: u32 = x(174);
const MTMSRD: u32 = x(178);
const MSGSND: u32 = x(206);
const MSGCLR: u32 = x(238);
const DCBTST: u32 = x(246);
const TLBIEL: u32 = x(274);
const DCBT: u32 = x(278);
const TLBIE: u32 = x(306);
const SLBSYNC: u32 = x(338);
const MFSPR: u32 = x(339);
const SLBMTE: u32 = x(402);
const SLBIE: u32 = x(434);
const SLBIEG: u32 = x(466);
const MTSPR: u32 = x(467);
const SLBIA: u32 = x(498);
const TLBSYNC: u32 = x(566);
const HASHSTP: u32 = x(658);
const HASHCHKP: u32 = x(690);
const COPY: u32 = x(774) | 1 << 21;
const CPABORT: u32 = x(838);
const SLBIAG: u32 = x(850);
const SLBMFEV: u32 = x(851);
const MSGSYNC: u32 = x(886);
const PASTE: u32 = x(902) | 1;
const SLBMFEE: u32 = x(915);
const SLBFEE: u32 = x(979) | 1;
const ICBI: u32 = x(982);
const DCBZ: u32 = x(1014);

pub(super) fn lookup(w: u32) -> Option<Op> {
    use Privilege::{
        Hypervisor as H, Problem as U, Supervisor as P, SupervisorOrHypervisor as PH,
        Ultravisor as V,
    };
    let mut code = w & 0xfc00_07fe;
    // The full diagrams fix one copy selector and two mandatory
    // record bits outside the ten-bit XO. Validate them in decode().
    if code == x(774) {
        code = COPY;
    }
    if code == x(902) || code == x(979) {
        code |= 1;
    }
    let (name, fields, base, privilege): (_, &'static [Field], _, _) = match code {
        RFID => ("rfid", &[], PPC64, P),
        RFSCV => ("rfscv", &[], P9, P),
        HRFID => ("hrfid", &[], PPC64, H),
        URFID => ("urfid", &[], P9, V),
        STOP => ("stop", &[], P9, P),
        ICBT => ("icbt", &[Uns(21, 4), BLOCK], P8, U),
        WAIT => ("wait", &[Uns(21, 2), Uns(16, 2)], PPC32, U),
        DCBST => ("dcbst", &[BLOCK], PPC32, U),
        MSGSNDU => ("msgsndu", &[RB], P9, V),
        MFMSR => ("mfmsr", &[RT], PPC32, P),
        DCBF => ("dcbf", &[BLOCK, Uns(21, 3)], PPC32, U),
        MSGCLRU => ("msgclru", &[RB], P9, V),
        MSGSNDP => ("msgsndp", &[RB], P8, P),
        MTMSR => ("mtmsr", &[RT, L], PPC32, P),
        MSGCLRP => ("msgclrp", &[RB], P8, P),
        MTMSRD => ("mtmsrd", &[RT, L], PPC64, P),
        MSGSND => ("msgsnd", &[RB], P8, H),
        MSGCLR => ("msgclr", &[RB], P8, H),
        DCBTST => ("dcbtst", &[BLOCK, Uns(21, 5)], PPC32, U),
        TLBIEL => ("tlbiel", TLB, PPC64, PH),
        DCBT => ("dcbt", &[BLOCK, Uns(21, 5)], PPC32, U),
        TLBIE => ("tlbie", TLB, PPC64, PH),
        SLBSYNC => ("slbsync", &[], P9, P),
        MFSPR => ("mfspr", &[RT, Field::Spr], PPC32, U),
        SLBMTE => ("slbmte", &[RT, RB], PPC64, P),
        SLBIE => ("slbie", &[RB], PPC64, P),
        SLBIEG => ("slbieg", &[RT, RB], P9, PH),
        MTSPR => ("mtspr", &[Field::Spr, RT], PPC32, U),
        SLBIA => ("slbia", &[Uns(21, 3)], PPC64, P),
        TLBSYNC => ("tlbsync", &[], PPC32, PH),
        HASHSTP => ("hashstp", &[RB, HashMem], P10, P),
        HASHCHKP => ("hashchkp", &[RB, HashMem], P10, P),
        COPY => ("copy", &[AREA], P9, U),
        CPABORT => ("cpabort", &[], P9, U),
        SLBIAG => ("slbiag", &[RT, L], P9, PH),
        SLBMFEV => ("slbmfev", &[RT, RB, L], PPC64, P),
        MSGSYNC => ("msgsync", &[], P9, H),
        PASTE => ("paste.", &[AREA, Uns(21, 1)], P9, U),
        SLBMFEE => ("slbmfee", &[RT, RB, L], PPC64, P),
        SLBFEE => ("slbfee.", &[RT, RB], PPC64, P),
        ICBI => ("icbi", &[BLOCK], PPC32, U),
        DCBZ => ("dcbz", &[BLOCK], PPC32, U),
        _ => return None,
    };
    Some(Op {
        code,
        name,
        base,
        fields,
        privilege,
    })
}

impl Op {
    /// Validate a system form ID and return its [`Op`] handle.
    pub fn from_code(code: u32) -> Option<Self> {
        lookup(code).filter(|op| op.code == code)
    }
    /// Return the system [`Op`] matching a decoded instruction, if any.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        if i.profile.target != Target::Power || i.profile.options & VLE != 0 {
            return None;
        }
        Self::from_code(i.code)
    }
    /// Look up a system form by case-insensitive canonical mnemonic.
    pub fn select(name: &str) -> Option<Self> {
        forms().find(|op| op.mnemonic().eq_ignore_ascii_case(name))
    }
    /// Return the numeric form ID matching [`Instruction::code`].
    pub const fn code(self) -> u32 {
        self.code
    }
    /// Return the canonical mnemonic.
    pub const fn mnemonic(self) -> &'static str {
        self.name
    }
    /// Return the fixed and operand bitmasks for this form.
    pub fn encoding(self) -> Encoding {
        let mut enc = Encoding {
            fixed_mask: u32::MAX,
            fixed_bits: self.code,
            operand_masks: [0; 5],
        };
        for (f, item) in self.fields.iter().zip(&mut enc.operand_masks) {
            *item = f.mask();
            enc.fixed_mask &= !*item;
        }
        enc
    }
    /// Build a valid example instruction at IP zero on the minimum profile.
    pub fn example(self) -> Result<Instruction<'static>> {
        let word = self.code
            | match self.code {
                MFSPR | MTSPR | HASHSTP | HASHCHKP => 1 << 16,
                PASTE => 1 << 21,
                _ => 0,
            };
        let mut i = Instruction::new(self.base, 0, &[], 0, "");
        decode(&mut i, word, self)?;
        i.advance = 4;
        Ok(i)
    }
    /// Assemble this system form with `args` at `ip` under `p`.
    #[cfg(feature = "asm")]
    pub fn assemble(
        self,
        p: Profile,
        ip: u64,
        args: &[Operand<'_>],
    ) -> Result<Instruction<'static>> {
        check(p, ip)?;
        if p.options & VLE != 0 {
            return Err(Error::Profile);
        }
        if args.len() != self.fields.len() {
            return Err(Error::Operand);
        }
        let mut req = Instruction::new(p, ip, &[], self.code, "");
        req.operands[..args.len()].copy_from_slice(args);
        let mut i = Instruction::new(p, ip, &[], 0, "");
        decode(&mut i, word(&req, self)?, self)?;
        i.advance = 4;
        Ok(i)
    }
}

/// Enumerate all Book II/III system instruction forms.
pub fn forms() -> impl Iterator<Item = Op> {
    [19, 31]
        .into_iter()
        .flat_map(|primary| (0..1024).filter_map(move |xo| lookup(primary << 26 | xo << 1)))
}

fn legality(op: Op, p: Profile, w: u32) -> Result<bool> {
    if !fields::supports(p, op.base) {
        return Err(Error::Unsupported);
    }
    let later = fields::supports(p, P9);
    let newest = fields::supports(p, P10);
    let high = w >> 21 & 31;
    let low = w >> 16 & 15;
    match op.code {
        MFSPR | MTSPR => {
            let n = ((w >> 16 & 31) | (w >> 6 & 992)) as u16;
            return Ok(Spr::from_number(n)
                .and_then(|s| s.access(op.code == MTSPR))
                .is_some());
        }
        // Reserved selectors have a known shape but no portable semantics.
        DCBF if matches!(high, 2 | 5 | 7) => return Ok(false),
        DCBF if high == 3 && !later || high >= 4 && !newest => return Err(Error::Unsupported),
        SLBIA if high == 5 => return Ok(false),
        WAIT if high == 3 => return Ok(false),
        WAIT if (high == 1 && !later) || (high == 2 || low != 0) && !newest => {
            return Err(Error::Unsupported);
        }
        PASTE if high == 0 && !newest => return Err(Error::Unsupported),
        SLBIAG if low != 0 && !newest => return Err(Error::Unsupported),
        SLBMFEV | SLBMFEE if low != 0 && !later => return Err(Error::Unsupported),
        TLBIE | TLBIEL if !later && (low != 0 || op.code == TLBIEL && high != 0) => {
            return Err(Error::Unsupported);
        }
        // Book III pp. 1176 and 1183. RIC=3 is global HPT group
        // invalidation. PRS=1 is impossible for either value of effR.
        TLBIEL if low >> 2 == 3 => return Err(Error::Invalid),
        TLBIE if low & 14 == 14 => return Err(Error::Invalid),
        _ => {}
    }
    Ok(true)
}

pub(super) fn recognize(p: Profile, w: u32, op: Op) -> Result<PowerHead> {
    let mut fixed_mask = u32::MAX;
    for f in op.fields {
        fixed_mask &= !f.mask();
    }
    if w & fixed_mask != op.code {
        return Err(Error::Invalid);
    }
    if matches!(op.code, HASHSTP | HASHCHKP) && (w >> 16) & 31 == 0 {
        return Err(Error::Invalid);
    }
    let available = legality(op, p, w)?;
    let flow = if !available {
        Flow::Next
    } else {
        match op.code {
            RFID | HRFID | URFID | RFSCV => Flow::Return,
            STOP => Flow::Stop,
            _ => Flow::Next,
        }
    };
    Ok(PowerHead {
        code: op.code,
        flow,
        available,
        op_count: op.fields.len() as u8,
    })
}

pub(super) fn decode(i: &mut Instruction<'_>, w: u32, op: Op) -> Result<()> {
    let enc = op.encoding();
    if w & enc.fixed_mask != op.code {
        return Err(Error::Invalid);
    }
    i.code = op.code;
    i.mnemonic = op.name;
    for (&f, dst) in op.fields.iter().zip(&mut i.operands) {
        *dst = f.unpack(w)?;
    }
    if !legality(op, i.profile, w)? {
        i.available = false;
        return Ok(());
    }
    effects::apply(i, op)
}

#[cfg(feature = "encode")]
pub(super) fn word(i: &Instruction<'_>, op: Op) -> Result<u32> {
    if !i.available {
        return Err(Error::Invalid);
    }
    if i.operands().len() != op.fields.len() {
        return Err(Error::Operand);
    }
    let mut w = op.code;
    for (f, &arg) in op.fields.iter().zip(&i.operands) {
        w |= f.pack(arg)?;
    }
    if !legality(op, i.profile, w)? {
        return Err(Error::Invalid);
    }
    Ok(w)
}
