use super::*;

/// Potential dependencies, excluding implicit handler accesses. Bits 0–9
/// have the same assignments as extended::special.
pub mod special {
    pub use super::super::extended::special::*;
    /// Hypervisor Save/Restore Register 0 (`HSRR0`).
    pub const HSRR0: u32 = 1 << 10;
    /// Hypervisor Save/Restore Register 1 (`HSRR1`).
    pub const HSRR1: u32 = 1 << 11;
    /// Ultravisor Save/Restore Register 0 (`USRR0`).
    pub const USRR0: u32 = 1 << 12;
    /// Ultravisor Save/Restore Register 1 (`USRR1`).
    pub const USRR1: u32 = 1 << 13;
    /// Processor Stop Status and Control Register (`PSSCR`).
    pub const PSSCR: u32 = 1 << 14;
    /// Hash Privileged Key Register (`HASHPKEYR`).
    pub const HASHPKEYR: u32 = 1 << 15;
    /// Copy/paste internal buffer state.
    pub const COPY_BUFFER: u32 = 1 << 16;
    /// Segment Lookaside Buffer (`SLB`) state.
    pub const SLB: u32 = 1 << 17;
    /// Translation Lookaside Buffer (`TLB`) state.
    pub const TLB: u32 = 1 << 18;
    /// Fixed-Point Exception Register (`XER`).
    pub const XER: u32 = 1 << 19;
    /// Doorbell message state.
    pub const MESSAGE: u32 = 1 << 20;
    /// Load-and-reserve memory reservation state.
    pub const RESERVATION: u32 = 1 << 21;
    /// Authority Mask Override Register (`AMOR`).
    pub const AMOR: u32 = 1 << 22;
    /// User Authority Mask Override Register (`UAMOR`).
    pub const UAMOR: u32 = 1 << 23;
    /// Logical Partition Control Register (`LPCR`).
    pub const LPCR: u32 = 1 << 24;
    /// Logical Partition ID Register (`LPIDR`).
    pub const LPIDR: u32 = 1 << 25;
    /// Time Base (`TB`/`TBU`).
    pub const TIME_BASE: u32 = 1 << 26;
}

/// Architectural access class and state effects for a system instruction.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Info {
    /// Required architectural privilege class.
    pub privilege: Privilege,
    /// Bitmask of potentially read special state (see [`special`]).
    pub special_read: u32,
    /// Bitmask of potentially written special state (see [`special`]).
    pub special_written: u32,
    /// MFSPR or MTSPR path, including the architected no-op numbers.
    pub spr: Option<Spr>,
    /// Whether the instruction reads the target SPR.
    pub spr_read: bool,
    /// Whether the instruction writes the target SPR.
    pub spr_written: bool,
    /// Whether the instruction is architecturally a no-op.
    pub no_op: bool,
    /// Whether trapping depends on a runtime condition.
    pub conditional_trap: bool,
    /// Cache control or hint. Address generation still reads GPRs.
    pub address_only: bool,
    /// Whether the store depends on a runtime condition (`paste.`).
    pub conditional_store: bool,
    /// A TH value with no defined hint, or a reserved WAIT PL value.
    pub undefined_hint: bool,
    /// Implementation-specific nonzero L in SLBMFEV or SLBMFEE.
    pub implementation_specific: bool,
    /// Whether the instruction requires `MSR.SF = 1` semantics.
    pub requires_sf: bool,
}

fn mapped(n: u16) -> u32 {
    use special::*;
    match n {
        1 => XER,
        8 => LR,
        9 => CTR,
        26 => SRR0,
        27 => SRR1,
        157 => UAMOR,
        268 | 269 | 284..=286 => TIME_BASE,
        314 => HSRR0,
        315 => HSRR1,
        318 => LPCR,
        319 => LPIDR,
        349 => AMOR,
        468 => HASHKEYR,
        469 => HASHPKEYR,
        506 => USRR0,
        507 => USRR1,
        800..=803 | 806 => BESCR,
        805 => EBBRR,
        815 => TAR,
        823 | 855 => PSSCR,
        _ => 0,
    }
}

fn details(i: &Instruction<'_>, op: Op) -> Option<Info> {
    use special::*;
    let mut m = Info {
        privilege: op.privilege,
        special_read: 0,
        special_written: 0,
        spr: None,
        spr_read: false,
        spr_written: false,
        no_op: false,
        conditional_trap: false,
        address_only: false,
        conditional_store: false,
        undefined_hint: false,
        implementation_specific: false,
        requires_sf: false,
    };
    let [a, b, c, ..] = i.operands;
    match op.code {
        MFSPR | MTSPR => {
            let writing = op.code == MTSPR;
            let Imm(number) = (if writing { a } else { b }) else {
                return None;
            };
            let spr = Spr::from_number(number.try_into().ok()?)?;
            m.spr = Some(spr);
            m.privilege = spr.access(writing)?;
            m.no_op = spr.bits == 0;
            if !m.no_op {
                m.spr_written = writing;
                // Masked and set/clear writes depend on prior contents.
                m.spr_read = !writing || matches!(number, 13 | 29 | 61 | 336 | 800..=803);
                if m.spr_read {
                    m.special_read = mapped(spr.number);
                }
                if writing {
                    m.special_written = mapped(spr.number);
                    m.special_read |= match number {
                        13 => AMOR | UAMOR,
                        29 | 61 | 157 => AMOR,
                        _ => 0,
                    };
                }
            }
        }
        RFID | RFSCV | HRFID | URFID => {
            m.special_read = MSR
                | match op.code {
                    RFID => SRR0 | SRR1,
                    RFSCV => LR | CTR,
                    HRFID => HSRR0 | HSRR1,
                    _ => USRR0 | USRR1,
                };
            m.special_written = MSR;
        }
        STOP => m.special_read = PSSCR,
        MFMSR => m.special_read = MSR,
        MTMSR | MTMSRD => {
            m.special_read = MSR;
            m.special_written = MSR;
        }
        HASHSTP | HASHCHKP => {
            m.special_read = HASHPKEYR;
            m.conditional_trap = op.code == HASHCHKP;
        }
        WAIT => {
            m.undefined_hint = b != Imm(0);
            m.no_op = a == Imm(2) && m.undefined_hint;
            if a == Imm(1) {
                m.special_read = RESERVATION;
            }
        }
        ICBT | ICBI | DCBF | DCBST => m.address_only = true,
        DCBT | DCBTST => {
            m.address_only = true;
            m.undefined_hint = !matches!(b, Imm(0 | 8..=16)) && !(op.code == DCBT && b == Imm(17));
        }
        COPY | CPABORT => m.special_written = COPY_BUFFER,
        PASTE => {
            m.special_read = COPY_BUFFER | XER;
            m.special_written = COPY_BUFFER;
            m.conditional_store = true;
            if b == Imm(0) {
                m.privilege = Privilege::Supervisor;
            }
        }
        SLBMFEV | SLBMFEE => {
            m.special_read = SLB | LPCR;
            m.implementation_specific = c == Imm(1);
        }
        SLBFEE => m.special_read = SLB | LPCR | XER,
        SLBMTE => m.special_written = SLB,
        SLBIE | SLBIA | SLBIEG | SLBIAG => {
            m.special_read = SLB;
            m.special_written = SLB;
            if matches!(op.code, SLBIEG | SLBIAG) {
                m.special_read |= LPCR | LPIDR | MSR;
            }
        }
        TLBIE | TLBIEL => {
            m.special_read = LPCR | MSR | TLB;
            if op.code == TLBIE {
                m.special_read |= LPIDR;
            }
            if op.code == TLBIEL && i.operands[3] == Imm(1) {
                m.privilege = Privilege::Supervisor;
            }
            m.special_written = TLB;
            m.requires_sf = true;
        }
        TLBSYNC => m.special_read = LPCR,
        MSGSNDU | MSGSNDP | MSGSND | MSGCLRU | MSGCLRP | MSGCLR => m.special_written = MESSAGE,
        _ => {}
    }
    Some(m)
}

/// Inspect an available decoded or assembled form. The privilege class
/// and state masks are architectural requirements, independent of the
/// current thread's privilege and without execution of the instruction.
pub fn info(i: &Instruction<'_>) -> Option<Info> {
    let op = Op::of(i)?;
    if !i.available || !fields::supports(i.profile, op.base) {
        return None;
    }
    details(i, op)
}

pub(super) fn apply(i: &mut Instruction<'_>, op: Op) -> Result<()> {
    for operand in i.operands() {
        if matches!(operand,Mem(m) if m.base==0) {
            i.modifiers |= ZERO_BASE;
            break;
        }
    }
    match op.code {
        MFSPR | MTSPR => {
            let m = details(i, op).ok_or(Error::Invalid)?;
            if m.no_op {
                return Ok(());
            }
            let read = op.code == MFSPR;
            i.modifiers |= match (m.spr.unwrap().number, read) {
                (1, true) => READ_XER,
                (1, false) => WRITE_XER,
                (8, true) => READ_LR,
                (8, false) => WRITE_LR,
                (9, true) => READ_CTR,
                (9, false) => WRITE_CTR,
                (268 | 269, true) => READ_TIME_BASE,
                _ => 0,
            };
            if read {
                i.effects.writes = 1;
            } else {
                i.effects.reads = 2;
            }
        }
        RFID | HRFID | URFID | RFSCV => {
            i.flow = Flow::Return;
            if op.code == RFSCV {
                i.modifiers |= READ_LR | READ_CTR;
            }
        }
        STOP => i.flow = Flow::Stop,
        WAIT if i.operands[0] == Imm(1) => i.modifiers |= READ_RESERVATION,
        MFMSR => i.effects.writes = 1,
        MTMSR | MTMSRD | MSGSNDU | MSGCLRU | MSGSND | MSGCLR | MSGSNDP | MSGCLRP | SLBIE
        | SLBIAG | COPY => i.effects.reads = 1,
        TLBIE | TLBIEL | SLBMTE | SLBIEG | HASHCHKP => i.effects.reads = 3,
        SLBMFEV | SLBMFEE | SLBFEE => {
            i.effects.reads = 2;
            i.effects.writes = 1;
        }
        HASHSTP => {
            i.effects.reads = 1;
            i.effects.writes = 2;
        }
        DCBZ | PASTE => i.effects.writes = 1,
        _ => {}
    }
    if matches!(op.code, PASTE | SLBFEE) {
        record(i);
        i.effects.cleared = 0xc000_0000;
    }
    Ok(())
}
