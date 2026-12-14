//! A64 system-register transfers, SYS operations and barriers. Register IDs are the architectural op0:op1:CRn:CRm:op2 bits.
//! Access permissions and physical register availability are not checked.
use super::*;
mod forms;
mod numbered;
mod operation;
mod registers;
#[cfg(feature = "format")]
pub(crate) use forms::DSB_NXS;
pub(crate) use forms::brief as brief_extra;
pub(crate) use forms::decode as decode_extra;
pub(crate) use forms::unallocated as unallocated_pstate;
pub use forms::{Form, UNALLOCATED_PSTATE, forms};
pub use operation::{Arguments, Operation, operations};

/// An A64 system register selector for MRS, MSR, MRRS and MSRR. The ID packs
/// op0:op1:CRn:CRm:op2 into 16 bits, so op0 occupies bits 15:14 and every valid ID
/// is at least 0x8000.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Register(u16);
impl Register {
    /// Pack a generic `S<op0>_<op1>_C<CRn>_C<CRm>_<op2>` register specifier.
    pub fn new(op0: u8, op1: u8, crn: u8, crm: u8, op2: u8) -> Result<Self> {
        if !(2..=3).contains(&op0) || op1 > 7 || crn > 15 || crm > 15 || op2 > 7 {
            return Err(Error::Range);
        }
        Ok(Self(
            u16::from(op0) << 14
                | u16::from(op1) << 11
                | u16::from(crn) << 7
                | u16::from(crm) << 3
                | u16::from(op2),
        ))
    }
    /// The packed op0:op1:CRn:CRm:op2 selector.
    pub const fn id(self) -> u16 {
        self.0
    }
    /// Wrap a packed selector. Returns None below 0x8000, where op0 would be 0 or 1.
    pub const fn from_id(id: u16) -> Option<Self> {
        if id >= 0x8000 { Some(Self(id)) } else { None }
    }
    /// The five fields in order: op0, op1, CRn, CRm and op2.
    pub const fn fields(self) -> [u8; 5] {
        [
            (self.0 >> 14) as u8,
            (self.0 >> 11 & 7) as u8,
            (self.0 >> 7 & 15) as u8,
            (self.0 >> 3 & 15) as u8,
            (self.0 & 7) as u8,
        ]
    }
    /// Resolve a direction-sensitive MRS/MSR spelling, including any selected
    /// vendor names. Names do not assert hardware support or access rights.
    pub fn name_for(self, p: Profile, read: bool) -> Option<&'static str> {
        if p.mode != 64 || check_profile(p).is_err() {
            return None;
        }
        self.selected_name(p, read)
    }

    /// Look up an MRS or MSR operand by its canonical symbolic name.
    /// Use `new` or `from_id` for a numeric selector. Callers assembling
    /// MRRS/MSRR can check `pair_name` for a valid pair spelling.
    pub fn from_name(p: Profile, read: bool, name: &str) -> Result<Self> {
        if p.mode != 64 || check_profile(p).is_err() {
            return Err(Error::Profile);
        }
        if name.is_empty() || !name.is_ascii() {
            return Err(Error::Operand);
        }
        // Keep a single source of names. The index is already available in
        // decoded operands, so only symbolic lookup needs this search.
        (0x8000..=u16::MAX)
            .map(Self)
            .find(|r| {
                r.selected_name(p, read)
                    .is_some_and(|s| s.eq_ignore_ascii_case(name))
            })
            .ok_or(Error::Operand)
    }

    fn selected_name(self, p: Profile, read: bool) -> Option<&'static str> {
        self.name(read).or_else(|| {
            if p.options & APPLE_M1_SYS != 0 {
                apple::name(self, read)
            } else {
                None
            }
        })
    }
    /// Standard MRS (read) or MSR (write) spelling of this selector.
    pub fn name(self, read: bool) -> Option<&'static str> {
        registers::name(self.0, read)
    }
    /// MRRS and MSRR use a smaller set of names, identical in both directions.
    pub fn pair_name(self) -> Option<&'static str> {
        registers::pair(self.0)
    }
}
/// NZCV, the condition flags (S3_3_C4_C2_0).
pub const NZCV: Register = Register(0xda10);
/// RNDR, a random number (FEAT_RNG). Named only for reads.
pub const RNDR: Register = Register(0xd920);
/// RNDRRS, a reseeded random number (FEAT_RNG). Named only for reads.
pub const RNDRRS: Register = Register(0xd921);
/// FPCR, the floating-point control register.
pub const FPCR: Register = Register(0xda20);
/// FPSR, the floating-point status register.
pub const FPSR: Register = Register(0xda21);
/// TPIDR_EL0, the EL0 read/write software thread ID register.
pub const TPIDR_EL0: Register = Register(0xde82);

const MRS: u32 = 0xd530_0000;
const MSR: u32 = 0xd510_0000;
const SYS: u32 = 0xd508_0000;
const SYSL: u32 = 0xd528_0000;
const HINT: u32 = 0xd503_201f;
// Keep the original NOP ID, whose fixed bits equal the generic HINT base.
const HINT_ID: u32 = HINT - 1;

/// Seven-bit A64 HINT selector. Optional operations can act as NOPs on
/// processors without the corresponding extension. Names describe the
/// assigned encodings independently of the current execution context.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Hint(u8);

impl Hint {
    /// A hint selector from the seven-bit CRm:op2 immediate. Returns None above 127.
    pub fn from_immediate(n: u8) -> Option<Self> {
        (n < 128).then_some(Self(n))
    }

    /// The hint of a decoded or constructed A64 HINT-space instruction, or None for other
    /// instructions, targets and modes.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        if i.profile.target != Target::Arm || i.profile.mode != 64 {
            return None;
        }
        match (i.code, i.operands[0]) {
            (HINT_ID, Imm(n @ 6..=127)) => Some(Self(n as u8)),
            (code, Operand::None) if code & 0xffff_f01f == HINT && code >> 5 & 127 < 6 => {
                Some(Self((code >> 5 & 127) as u8))
            }
            _ => None,
        }
    }

    /// The seven-bit CRm:op2 immediate.
    pub const fn immediate(self) -> u8 {
        self.0
    }

    /// Assigned mnemonic and optional keyword or implicit register spelling.
    pub fn spelling(self) -> Option<(&'static str, &'static str)> {
        Some(match self.0 {
            0 => ("nop", ""),
            1 => ("yield", ""),
            2 => ("wfe", ""),
            3 => ("wfi", ""),
            4 => ("sev", ""),
            5 => ("sevl", ""),
            6 => ("dgh", ""),
            7 => ("xpaclri", ""),
            8 => ("pacia1716", ""),
            10 => ("pacib1716", ""),
            12 => ("autia1716", ""),
            14 => ("autib1716", ""),
            16 => ("esb", ""),
            17 => ("psb", "csync"),
            18 => ("tsb", "csync"),
            19 => ("gcsb", "dsync"),
            20 => ("csdb", ""),
            22 => ("clrbhb", ""),
            24 => ("paciaz", ""),
            25 => ("paciasp", ""),
            26 => ("pacibz", ""),
            27 => ("pacibsp", ""),
            28 => ("autiaz", ""),
            29 => ("autiasp", ""),
            30 => ("autibz", ""),
            31 => ("autibsp", ""),
            32 => ("bti", ""),
            34 => ("bti", "c"),
            36 => ("bti", "j"),
            38 => ("bti", "jc"),
            39 => ("pacm", ""),
            40 => ("chkfeat", "x16"),
            48 => ("stshh", "keep"),
            49 => ("stshh", "strm"),
            50 => ("shuh", ""),
            51 => ("shuh", "ph"),
            52 => ("stcph", ""),
            _ => return None,
        })
    }

    /// Construct the HINT instruction at `ip`. Returns the [`check_profile`] errors for an
    /// invalid profile, `Error::Alignment` for an IP that is not a multiple
    /// of 4 and `Error::Profile` outside A64.
    #[cfg(feature = "asm")]
    pub fn assemble(self, p: Profile, ip: u64) -> Result<Instruction<'static>> {
        validate(p, ip)?;
        if p.mode != 64 {
            return Err(Error::Profile);
        }
        let mut i = Instruction::new(p, ip, &[], 0, "");
        a64::decode(&mut i, HINT | u32::from(self.0) << 5)?;
        i.advance = 4;
        Ok(i)
    }
}
const CLREX: u32 = 0xd503_305f;
const DSB: u32 = 0xd503_309f;
const DMB: u32 = 0xd503_30bf;
const ISB: u32 = 0xd503_30df;
const DAIFSET: u32 = 0xd503_40df;
const DAIFCLR: u32 = 0xd503_40ff;
const SPSEL: u32 = 0xd500_40bf;
const ERET: u32 = 0xd69f_03e0;
const DRPS: u32 = 0xd6bf_03e0;

#[cfg(feature = "wip-arm32")]
fn barrier32(mode: u32, w: u32) -> Option<(u32, &'static str)> {
    let base = if mode == 16 { 0xf3bf_8f00 } else { 0xf57f_f000 };
    if w == base | if mode == 16 { 0x2f } else { 0x1f } {
        return Some((w, "clrex"));
    }
    if w & 0xffff_ff00 != base {
        return None;
    }
    let name = match w >> 4 & 15 {
        4 => "dsb",
        5 => "dmb",
        6 => "isb",
        _ => return None,
    };
    Some((w & !15, name))
}

#[cfg(feature = "wip-arm32")]
pub(crate) fn decode32(i: &mut Instruction<'_>, w: u32) -> Option<Result<()>> {
    let (code, name) = barrier32(i.profile.mode, w)?;
    if i.modifiers & IN_VPT != 0 {
        return Some(Err(Error::Context));
    }
    if name == "dsb"
        && matches!(w & 15, 0 | 4)
        && condition(i).is_some()
        && i.profile.extensions_1 & R_PROFILE == 0
    {
        return Some(Err(Error::Context));
    }
    let option = if name == "clrex" {
        Operand::None
    } else {
        Imm(u64::from(w & 15))
    };
    set(i, code, name, &[option], 0, 0);
    Some(Ok(()))
}
#[cfg(feature = "encode")]
#[cfg(feature = "wip-arm32")]
pub(crate) fn encode32(i: &Instruction<'_>) -> Option<Result<u32>> {
    let (code, name) = barrier32(i.profile.mode, i.code)?;
    Some(if name == "clrex" {
        Ok(code)
    } else if let Imm(v @ 0..=15) = i.operands[0] {
        Ok(code | v as u32)
    } else {
        Err(Error::Operand)
    })
}

/// The form ID and flow of [decode64], without operands. These forms are
/// always available.
pub(crate) fn brief64(w: u32) -> Option<a64::base::Head> {
    let group = w & 0xfff0_0000;
    let (code, flow) = if matches!(group, MRS | MSR) {
        (group, Flow::Next)
    } else if matches!(w & 0xfff8_0000, SYS | SYSL) {
        (w & 0xfff8_0000, Flow::Next)
    } else if w & 0xffff_f01f == HINT && w >> 5 & 127 >= 6 {
        (HINT_ID, Flow::Next)
    } else if matches!(w, ERET | DRPS) {
        (w, Flow::Return)
    } else if matches!(w & 0xffe0_001f, 0xd4a0_0001..=0xd4a0_0003) {
        (w & 0xffe0_001f, Flow::Trap)
    } else if matches!(w & !0xf00, CLREX | DSB | DMB | ISB) {
        (w & !0xf00, Flow::Next)
    } else {
        return None;
    };
    Some(a64::base::Head::extended(code, 0, true).with_flow(flow))
}

pub(crate) fn decode64(i: &mut Instruction<'_>, w: u32) -> bool {
    let rt = Reg((32 + (w & 31)) as u16);
    let read = w & 1 << 21 != 0;
    let group = w & 0xfff0_0000;
    if matches!(group, MRS | MSR) {
        let id = (w >> 5) as u16;
        if read {
            set(i, MRS, "mrs", &[rt, Reg(id)], 2, 1)
        } else {
            set(i, MSR, "msr", &[Reg(id), rt], 2, 1)
        }
        if id == NZCV.id() {
            if read {
                i.effects.read = crate::NZCV
            } else {
                i.effects.written = crate::NZCV
            }
        } else if read && matches!(Register(id), RNDR | RNDRRS) {
            // On completion the result is 0000 for success or 0100 for
            // failure. This also applies if Xt is the zero register.
            i.effects.written = ZF;
            i.effects.cleared = NF | CF | VF;
        }
    } else if matches!(w & 0xfff8_0000, SYS | SYSL) {
        let op1 = Imm((w >> 16 & 7).into());
        let n = Imm((w >> 12 & 15).into());
        let m = Imm((w >> 8 & 15).into());
        let op2 = Imm((w >> 5 & 7).into());
        if read {
            set(i, SYSL, "sysl", &[rt, op1, n, m, op2], 0, 1)
        } else {
            set(
                i,
                SYS,
                "sys",
                &[op1, n, m, op2, rt],
                if rt == Reg(XZR) { 0 } else { 16 },
                0,
            )
        }
    } else if w & 0xffff_f01f == HINT && w >> 5 & 127 >= 6 {
        set(i, HINT_ID, "hint", &[Imm((w >> 5 & 127).into())], 0, 0)
    } else if matches!(w, ERET | DRPS) {
        set(i, w, if w == ERET { "eret" } else { "drps" }, &[], 0, 0);
        i.flow = Flow::Return;
        i.effects.written = crate::NZCV;
    } else if matches!(w & 0xffe0_001f, 0xd4a0_0001..=0xd4a0_0003) {
        set(
            i,
            w & 0xffe0_001f,
            ["dcps1", "dcps2", "dcps3"][(w & 3) as usize - 1],
            &[Imm((w >> 5 & 65535).into())],
            0,
            0,
        );
        i.flow = Flow::Trap;
    } else {
        let code = w & !0xf00;
        let option = Imm((w >> 8 & 15).into());
        let name = match code {
            CLREX => "clrex",
            DSB => "dsb",
            DMB => "dmb",
            ISB => "isb",
            _ => return false,
        };
        set(i, code, name, &[option], 0, 0)
    }
    true
}

#[cfg(feature = "encode")]
pub(crate) fn encode64(i: &Instruction<'_>) -> Result<u32> {
    let [a, b, c, d, e] = i.operands;
    let bits = |v, n| -> Result<u32> {
        let x = imm(v)?;
        if x < 1u32 << n {
            Ok(x)
        } else {
            Err(Error::Range)
        }
    };
    if i.modifiers & SYSTEM_SBZ != 0 {
        return Err(Error::Operand);
    }
    if Form::of(i).is_some_and(|f| !f.enabled(i.profile) || !i.available) {
        return Err(Error::Profile);
    }
    let word = match i.code {
        MRS | MSR => {
            let (rt, sys) = if i.code == MRS { (a, b) } else { (b, a) };
            let Reg(id @ 0x8000..=0xffff) = sys else {
                return Err(Error::Operand);
            };
            u32::from(id) << 5 | r(rt)?
        }
        SYS | SYSL => {
            let [op1, n, m, op2, rt] = if i.code == SYS {
                [a, b, c, d, e]
            } else {
                [b, c, d, e, a]
            };
            bits(op1, 3)? << 16 | bits(n, 4)? << 12 | bits(m, 4)? << 8 | bits(op2, 3)? << 5 | r(rt)?
        }
        HINT_ID => return Ok(HINT | bits(a, 7)? << 5),
        CLREX | DMB | DSB | ISB => bits(a, 4)? << 8,
        ERET | DRPS => 0,
        0xd4a0_0001..=0xd4a0_0003 => bits(a, 16)? << 5,
        _ => forms::bits(i)?,
    };
    Ok(i.code | word)
}

/// The barrier instruction that `barrier` (feature `asm`) builds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Barrier {
    /// DMB, data memory barrier.
    DataMemory,
    /// DSB, data synchronization barrier.
    DataSynchronization,
    /// ISB, instruction synchronization barrier.
    InstructionSynchronization,
}

/// Construct a barrier with a four-bit architectural option, e.g. 11 for ISH.
#[cfg(feature = "asm")]
pub fn barrier(p: Profile, ip: u64, kind: Barrier, option: u8) -> Result<Instruction<'static>> {
    validate(p, ip)?;
    if option >= 16 {
        return Err(Error::Range);
    }
    let mut i = Instruction::new(p, ip, &[], 0, "");
    if p.mode == 64 {
        let word = match kind {
            Barrier::DataMemory => DMB,
            Barrier::DataSynchronization => DSB,
            Barrier::InstructionSynchronization => ISB,
        };
        if !decode64(&mut i, word | u32::from(option) << 8) {
            return Err(Error::Invalid);
        }
    }
    #[cfg(feature = "wip-arm32")]
    if p.mode != 64 {
        let base = if p.mode == 32 {
            0xf57f_f000
        } else {
            0xf3bf_8f00
        };
        let selector = match kind {
            Barrier::DataMemory => 0x50,
            Barrier::DataSynchronization => 0x40,
            Barrier::InstructionSynchronization => 0x60,
        };
        decode32(&mut i, base | selector | u32::from(option)).ok_or(Error::Invalid)??;
    }
    i.advance = 4;
    Ok(i)
}

/// Construct MRS (read) or MSR (write). Use architectural X-register
/// numbers, including 31 for XZR.
#[cfg(feature = "asm")]
pub fn transfer(
    p: Profile,
    ip: u64,
    read: bool,
    sys: Register,
    xt: u8,
) -> Result<Instruction<'static>> {
    validate(p, ip)?;
    if p.mode != 64 {
        return Err(Error::Profile);
    }
    if xt > 31 {
        return Err(Error::Operand);
    }
    let mut i = Instruction::new(p, ip, &[], 0, "");
    let word = if read { MRS } else { MSR } | u32::from(sys.id()) << 5 | u32::from(xt);
    if !decode64(&mut i, word) {
        return Err(Error::Invalid);
    }
    i.advance = 4;
    Ok(i)
}
