//! Legacy 0F AE and 0F C7. MXCSR and fence aliases stay in simd0f,
//! and the pre-existing CMPXCHG8B/16B recipe owns C7 /1.
use super::*;
use forms::{Form, Slot};

const AE: u16 = 0x1ae;
const C7: u16 = 0x1c7;
// Subop bits 1:0 encode the effective mandatory prefix. Bit 2 distinguishes
// register-only selectors from the memory alternatives. PTWRITE uses both.
const P66: u8 = 1;
const F3: u8 = 2;
const F2: u8 = 3;
const REG: u8 = 4;
const R66: u8 = REG | P66;
const RF3: u8 = REG | F3;
const RF2: u8 = REG | F2;

/// State management, cache lines, tracing, base registers, random numbers,
/// wait controls, virtualization and user interrupts in the two groups.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StateOp {
    /// FXSAVE (0F AE /0): save x87, MMX and SSE state to a 512-byte area.
    Fxsave,
    /// FXSAVE64 (REX.W 0F AE /0): FXSAVE with the 64-bit area layout.
    Fxsave64,
    /// FXRSTOR (0F AE /1): restore x87, MMX and SSE state from a 512-byte area.
    Fxrstor,
    /// FXRSTOR64 (REX.W 0F AE /1): FXRSTOR with the 64-bit area layout.
    Fxrstor64,
    /// XSAVE (0F AE /4): save the processor state components selected by EDX:EAX and XCR0.
    Xsave,
    /// XSAVE64 (REX.W 0F AE /4): XSAVE with the 64-bit layout.
    Xsave64,
    /// XRSTOR (0F AE /5): restore the selected processor state components.
    Xrstor,
    /// XRSTOR64 (REX.W 0F AE /5): XRSTOR with the 64-bit layout.
    Xrstor64,
    /// XSAVEOPT (0F AE /6): XSAVE that may skip unmodified state components.
    Xsaveopt,
    /// XSAVEOPT64 (REX.W 0F AE /6): XSAVEOPT with the 64-bit layout.
    Xsaveopt64,
    /// XSAVEC (0F C7 /4): XSAVE in the compacted format.
    Xsavec,
    /// XSAVEC64 (REX.W 0F C7 /4): XSAVEC with the 64-bit layout.
    Xsavec64,
    /// XSAVES (0F C7 /5): supervisor XSAVE in the compacted format.
    Xsaves,
    /// XSAVES64 (REX.W 0F C7 /5): XSAVES with the 64-bit layout.
    Xsaves64,
    /// XRSTORS (0F C7 /3): supervisor restore from the compacted format.
    Xrstors,
    /// XRSTORS64 (REX.W 0F C7 /3): XRSTORS with the 64-bit layout.
    Xrstors64,
    /// CLFLUSH (0F AE /7): flush the cache line containing a byte in memory.
    Clflush,
    /// CLFLUSHOPT (66 0F AE /7): optimized, weakly ordered cache line flush.
    Clflushopt,
    /// CLWB (66 0F AE /6): write back a cache line, which may stay cached.
    Clwb,
    /// CLRSSBSY (F3 0F AE /6): clear the busy flag of a supervisor shadow stack token.
    Clrssbsy,
    /// RDFSBASE (F3 0F AE /0, register): read the FS base into a 32- or 64-bit register.
    Rdfsbase,
    /// RDGSBASE (F3 0F AE /1, register): read the GS base into a 32- or 64-bit register.
    Rdgsbase,
    /// WRFSBASE (F3 0F AE /2, register): write the FS base from a 32- or 64-bit register.
    Wrfsbase,
    /// WRGSBASE (F3 0F AE /3, register): write the GS base from a 32- or 64-bit register.
    Wrgsbase,
    /// INCSSPD (F3 0F AE /5, register): increment the shadow stack pointer by 4 times
    /// the low byte of r32.
    Incsspd,
    /// INCSSPQ (F3 REX.W 0F AE /5, register): increment the shadow stack pointer by 8
    /// times the low byte of r64.
    Incsspq,
    /// PTWRITE (F3 0F AE /4): write a 32- or 64-bit register or memory value to the
    /// processor trace.
    Ptwrite,
    /// UMONITOR (F3 0F AE /6, register): arm user-level address monitoring at the register's
    /// address. The register width selects the address size.
    Umonitor,
    /// UMWAIT (F2 0F AE /6, register): user-level wait for a monitored store, with a TSC
    /// deadline in EDX:EAX.
    Umwait,
    /// TPAUSE (66 0F AE /6, register): timed pause until the TSC deadline in EDX:EAX.
    Tpause,
    /// RDRAND (0F C7 /6, register): read a hardware random number into a 16-, 32- or 64-bit
    /// register.
    Rdrand,
    /// RDSEED (0F C7 /7, register): read a random seed into a 16-, 32- or 64-bit register.
    Rdseed,
    /// RDPID (F3 0F C7 /7, register): read IA32_TSC_AUX into a register.
    Rdpid,
    /// SENDUIPI (F3 0F C7 /6, register): send a user interprocessor interrupt.
    Senduipi,
    /// VMPTRLD (0F C7 /6): load the current VMCS pointer from a 64-bit memory operand.
    Vmptrld,
    /// VMPTRST (0F C7 /7): store the current VMCS pointer to a 64-bit memory operand.
    Vmptrst,
    /// VMCLEAR (66 0F C7 /6): clear the VMCS at the 64-bit physical address in memory.
    Vmclear,
    /// VMXON (F3 0F C7 /6): enter VMX operation with the region at the 64-bit address in memory.
    Vmxon,
}
use StateOp::*;

impl StateOp {
    /// Every operation, in declaration order.
    pub const ALL: [Self; 38] = [
        Fxsave, Fxsave64, Fxrstor, Fxrstor64, Xsave, Xsave64, Xrstor, Xrstor64, Xsaveopt,
        Xsaveopt64, Xsavec, Xsavec64, Xsaves, Xsaves64, Xrstors, Xrstors64, Clflush, Clflushopt,
        Clwb, Clrssbsy, Rdfsbase, Rdgsbase, Wrfsbase, Wrgsbase, Incsspd, Incsspq, Ptwrite,
        Umonitor, Umwait, Tpause, Rdrand, Rdseed, Rdpid, Senduipi, Vmptrld, Vmptrst, Vmclear,
        Vmxon,
    ];

    // The final field is the form width in bytes. Zero means infer it
    // from the supplied operand. Area layout and operand width are distinct.
    const fn recipe(self) -> (&'static str, u16, u8, u8, u8) {
        match self {
            Fxsave => ("fxsave", AE, 0, 0, 4),
            Fxsave64 => ("fxsave64", AE, 0, 0, 8),
            Fxrstor => ("fxrstor", AE, 1, 0, 4),
            Fxrstor64 => ("fxrstor64", AE, 1, 0, 8),
            Xsave => ("xsave", AE, 4, 0, 4),
            Xsave64 => ("xsave64", AE, 4, 0, 8),
            Xrstor => ("xrstor", AE, 5, 0, 4),
            Xrstor64 => ("xrstor64", AE, 5, 0, 8),
            Xsaveopt => ("xsaveopt", AE, 6, 0, 4),
            Xsaveopt64 => ("xsaveopt64", AE, 6, 0, 8),
            Xrstors => ("xrstors", C7, 3, 0, 4),
            Xrstors64 => ("xrstors64", C7, 3, 0, 8),
            Xsavec => ("xsavec", C7, 4, 0, 4),
            Xsavec64 => ("xsavec64", C7, 4, 0, 8),
            Xsaves => ("xsaves", C7, 5, 0, 4),
            Xsaves64 => ("xsaves64", C7, 5, 0, 8),
            Clflush => ("clflush", AE, 7, 0, 1),
            Clflushopt => ("clflushopt", AE, 7, P66, 1),
            Clwb => ("clwb", AE, 6, P66, 1),
            Clrssbsy => ("clrssbsy", AE, 6, F3, 8),
            Rdfsbase => ("rdfsbase", AE, 0, RF3, 0),
            Rdgsbase => ("rdgsbase", AE, 1, RF3, 0),
            Wrfsbase => ("wrfsbase", AE, 2, RF3, 0),
            Wrgsbase => ("wrgsbase", AE, 3, RF3, 0),
            Ptwrite => ("ptwrite", AE, 4, F3, 0),
            Incsspd => ("incsspd", AE, 5, RF3, 4),
            Incsspq => ("incsspq", AE, 5, RF3, 8),
            Umonitor => ("umonitor", AE, 6, RF3, 0),
            Umwait => ("umwait", AE, 6, RF2, 0),
            Tpause => ("tpause", AE, 6, R66, 0),
            Rdrand => ("rdrand", C7, 6, REG, 0),
            Rdseed => ("rdseed", C7, 7, REG, 0),
            Rdpid => ("rdpid", C7, 7, RF3, 0),
            Senduipi => ("senduipi", C7, 6, RF3, 8),
            Vmptrld => ("vmptrld", C7, 6, 0, 8),
            Vmptrst => ("vmptrst", C7, 7, 0, 8),
            Vmclear => ("vmclear", C7, 6, P66, 8),
            Vmxon => ("vmxon", C7, 6, F3, 8),
        }
    }

    /// Canonical mnemonic.
    pub const fn mnemonic(self) -> &'static str {
        self.recipe().0
    }

    /// Build a checked form. Use 4096 memory bits for FXSAVE/FXRSTOR,
    /// and zero for the runtime-sized XSAVE family. UMONITOR selects
    /// an address size from the register. Calling this never accesses state.
    #[cfg(feature = "encode")]
    pub fn build(self, p: Profile, operand: Operand<'_>) -> Result<Instruction<'static>> {
        let (_, op, g, s, fixed) = self.recipe();
        let size = if fixed == 0 {
            construct::size_of(operand)?
        } else {
            fixed
        };
        let mods = if self == Umonitor && u32::from(size) * 8 != p.mode {
            ADDR_OVERRIDE
        } else {
            0
        };
        construct::make_with_subop(p, op, g, size, mods, &[operand], s)
    }
}

pub(super) fn contains(op: u16, g: u8) -> bool {
    op == AE || op == C7 && g != 1
}

fn operation(op: u16, g: u8, s: u8, size: u8) -> Option<StateOp> {
    let wide = |small, large| if size == 8 { large } else { small };
    let kind = match (op, g, s) {
        (AE, 0, 0) => wide(Fxsave, Fxsave64),
        (AE, 1, 0) => wide(Fxrstor, Fxrstor64),
        (AE, 4, 0) => wide(Xsave, Xsave64),
        (AE, 5, 0) => wide(Xrstor, Xrstor64),
        (AE, 6, 0) => wide(Xsaveopt, Xsaveopt64),
        (AE, 7, 0) => Clflush,
        (AE, 6, P66) => Clwb,
        (AE, 7, P66) => Clflushopt,
        (AE, 6, F3) => Clrssbsy,
        (AE, 0, RF3) => Rdfsbase,
        (AE, 1, RF3) => Rdgsbase,
        (AE, 2, RF3) => Wrfsbase,
        (AE, 3, RF3) => Wrgsbase,
        (AE, 4, F3) => Ptwrite,
        (AE, 5, RF3) => wide(Incsspd, Incsspq),
        (AE, 6, RF3) => Umonitor,
        (AE, 6, RF2) => Umwait,
        (AE, 6, R66) => Tpause,
        (C7, 3, 0) => wide(Xrstors, Xrstors64),
        (C7, 4, 0) => wide(Xsavec, Xsavec64),
        (C7, 5, 0) => wide(Xsaves, Xsaves64),
        (C7, 6, 0) => Vmptrld,
        (C7, 7, 0) => Vmptrst,
        (C7, 6, P66) => Vmclear,
        (C7, 6, F3) => Vmxon,
        (C7, 6, REG) => Rdrand,
        (C7, 7, REG) => Rdseed,
        (C7, 6, RF3) => Senduipi,
        (C7, 7, RF3) => Rdpid,
        _ => return None,
    };
    let valid = match kind.recipe().4 {
        0 if matches!(kind, Rdrand | Rdseed | Umonitor) => matches!(size, 2 | 4 | 8),
        0 => matches!(size, 4 | 8),
        fixed => size == fixed,
    };
    valid.then_some(kind)
}

/// Classify a form ID, independent of feature availability.
pub fn state_op(i: &Instruction<'_>) -> Option<StateOp> {
    if i.profile.target != Target::X86 {
        return None;
    }
    operation(
        forms::key(i.code),
        ((i.code >> 10) & 15) as u8,
        ((i.code >> 27) & 7) as u8,
        forms::from_size_tag(((i.code >> 14) & 15) as u8),
    )
}
/// Whether [`state_op`] classifies the instruction.
pub fn is_state(i: &Instruction<'_>) -> bool {
    state_op(i).is_some()
}

// Return None for existing CMPXCHG, MXCSR and fence recipes.
pub(super) fn selector(op: u16, mr: u8, os: bool, rep: u8) -> Result<Option<(u8, bool)>> {
    let g = (mr >> 3) & 7;
    if op == C7 && matches!(g, 0 | 2) {
        return Err(Error::Unsupported);
    }
    if op == C7 && g == 1 || op == AE && !os && rep == 0 && (matches!(g, 2 | 3) || mr >= 0xe8) {
        return Ok(None);
    }
    let reg = mr >= 0xc0;
    // 66 is operand size for random-number instructions. F2/F3
    // distinguish other operations, and PTWRITE reserves 66.
    if op == C7 && reg && g >= 6 && rep == 0 {
        return Ok(Some((REG, false)));
    }
    if op == AE && g == 4 && rep == 0xf3 {
        return if os {
            Err(Error::Invalid)
        } else {
            Ok(Some((F3, !reg)))
        };
    }
    let prefix = match rep {
        0xf2 => F2,
        0xf3 => F3,
        _ => u8::from(os),
    };
    let address = !reg || (op, g, prefix) == (AE, 6, F3);
    Ok(Some((prefix | if reg { REG } else { 0 }, address)))
}

pub(super) fn size(p: Profile, op: u16, g: u8, s: u8, os: bool, w: bool, addr: u8) -> u8 {
    match (op, g, s) {
        (AE, 7, _) | (AE, 6, P66) => 1,
        (AE, 6, F3) | (C7, 6 | 7, 0 | P66 | F3) | (C7, 6, RF3) => 8,
        (AE, 6, RF3) => addr / 8,
        (C7, 7, RF3) => {
            if p.mode == 64 {
                8
            } else {
                4
            }
        }
        (C7, 6 | 7, REG) if !w && ((p.mode == 16) ^ os) => 2,
        _ if w => 8,
        _ => 4,
    }
}

pub(super) fn form(op: u16, g: u8, size: u8, subop: u8) -> Result<Form> {
    let kind = operation(op, g, subop, size).ok_or(Error::Invalid)?;
    Ok(Form {
        op,
        g,
        size,
        subop,
        name: kind.mnemonic(),
        slots: [Slot::Rm(size), Slot::Empty, Slot::Empty],
    })
}

/// Variable-sized XSAVE* and XRSTOR* memory forms, both pointer layouts.
pub(super) fn xstate_area(f: Form) -> bool {
    matches!((f.op, f.g, f.subop), (AE, 4..=6, 0) | (C7, 3..=5, 0))
}

pub(super) fn validate(f: Form, p: Profile, mods: u64) -> Result<()> {
    // Intel APX specification 355828-009 p. 23 excludes REX2 even
    // when XSAVE* or XRSTOR* would use only the ordinary GPR set.
    if mods & !(REX2 | ADDR_OVERRIDE | SEGMENT_MASK) != 0
        || mods & REX2 != 0 && (p.mode != 64 || xstate_area(f))
    {
        return Err(Error::Invalid);
    }
    let valid = match (f.op, f.g, f.subop) {
        (AE, 0..=3, RF3) | (C7, 6, RF3) => p.mode == 64,
        (C7, 7, RF3) => (p.mode == 64) == (f.size == 8),
        (AE, 6, RF3) => f.size * 8 == address_bits(p, mods),
        (AE, 6, F3) | (C7, 6 | 7, 0 | P66 | F3) => true,
        _ => f.size != 8 || p.mode == 64,
    };
    if valid { Ok(()) } else { Err(Error::Invalid) }
}

pub(super) fn check_memory(f: Form, args: &[Operand<'_>], mods: u64) -> Result<()> {
    match args {
        [Operand::Reg(_)]
            if (f.subop & REG != 0 || f.op == AE && f.g == 4 && f.subop == F3)
                && (mods & ADDR_OVERRIDE == 0 || (f.op, f.g, f.subop) == (AE, 6, RF3)) =>
        {
            Ok(())
        }
        [Operand::Mem(_)] if f.subop & REG == 0 => Ok(()),
        _ => Err(Error::Operand),
    }
}

/// Resolve area width independently of the 32/64-bit pointer layout.
pub(super) fn memory_bits(f: Form) -> u16 {
    match (f.op, f.g, f.subop) {
        (AE, 0 | 1, 0) => 4096,
        _ if xstate_area(f) => 0,
        _ => u16::from(f.size) * 8,
    }
}

#[cfg(feature = "encode")]
pub(super) fn prefix(f: Form, mode: u32) -> (bool, u8, bool) {
    if f.op == C7 && f.subop == REG {
        return (
            f.size != 8 && ((mode == 16) ^ (f.size == 2)),
            0,
            f.size == 8,
        );
    }
    let w = f.size == 8 && !matches!((f.op, f.g, f.subop), (AE, 6, F3 | RF3) | (C7, 6 | 7, _));
    let rep = match f.subop & 3 {
        F2 => 0xf2,
        F3 => 0xf3,
        _ => 0,
    };
    (f.subop & 3 == P66, rep, w)
}

pub(super) fn available(i: &Instruction<'_>) -> bool {
    let p = i.profile;
    if i.modifiers & REX2 != 0 && p.options & APX == 0 {
        return false;
    }
    let Some(kind) = state_op(i) else {
        return false;
    };
    let bit = match kind {
        Fxsave | Fxsave64 | Fxrstor | Fxrstor64 => FXSR,
        Xsave | Xsave64 | Xrstor | Xrstor64 => XSAVE,
        Xsaveopt | Xsaveopt64 => XSAVEOPT,
        Xsavec | Xsavec64 => XSAVEC,
        Xsaves | Xsaves64 | Xrstors | Xrstors64 => XSAVES,
        Clflush => CLFSH,
        Clflushopt => CLFLUSHOPT,
        Clwb => CLWB,
        Rdfsbase | Rdgsbase | Wrfsbase | Wrgsbase => FSGSBASE,
        Ptwrite => PTWRITE,
        Umonitor | Umwait | Tpause => WAITPKG,
        Rdrand => RDRAND,
        Rdseed => RDSEED,
        Rdpid => RDPID,
        Senduipi => UINTR,
        Clrssbsy | Incsspd | Incsspq => return p.options & CET_SS != 0,
        Vmptrld | Vmptrst | Vmclear | Vmxon => return p.options & VMX != 0,
    };
    p.extensions & bit != 0
}

pub(super) fn effects(i: &Instruction<'_>) -> Effects {
    let Some(kind) = state_op(i) else {
        return Effects::default();
    };
    let mut e = Effects::default();
    match kind {
        // XSAVE and XSAVEOPT preserve parts of the old XSTATE_BV.
        Xsave | Xsave64 | Xsaveopt | Xsaveopt64 | Clrssbsy => {
            e.reads = 1;
            e.writes = 1;
        }
        Fxsave | Fxsave64 | Xsavec | Xsavec64 | Xsaves | Xsaves64 | Rdfsbase | Rdgsbase
        | Rdrand | Rdseed | Rdpid | Vmptrst => e.writes = 1,
        _ => e.reads = 1,
    }
    e.written = match kind {
        Rdrand | Rdseed | Umwait | Tpause | Clrssbsy => CF,
        Vmptrld | Vmclear | Vmxon => CF | ZF,
        _ => 0,
    };
    if e.written != 0 || kind == Vmptrst {
        e.cleared = STATUS & !e.written;
    }
    e
}
