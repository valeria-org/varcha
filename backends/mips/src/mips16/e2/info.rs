use super::super::Access;
use super::*;
use crate::BIG_ENDIAN;

/// Runtime condition gating a conditional move.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Default)]
#[repr(u8)]
pub enum Condition {
    #[default]
    /// `Always` variant.
    Always,
    /// `Zero` variant.
    Zero,
    /// `Nonzero` variant.
    Nonzero,
}
/// Control register access kind.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Default)]
#[repr(u8)]
pub enum Control {
    #[default]
    /// `None` variant.
    None,
    /// `ReadCp0` variant.
    ReadCp0,
    /// `WriteCp0` variant.
    WriteCp0,
    /// `ReadWriteCp0` variant.
    ReadWriteCp0,
    /// `ReadHardware` variant.
    ReadHardware,
}
/// Memory reservation behavior.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Default)]
#[repr(u8)]
pub enum Reservation {
    #[default]
    /// `None` variant.
    None,
    /// `LoadLinked` variant.
    LoadLinked,
    /// `StoreConditional` variant.
    StoreConditional,
    /// `WaitForClear` variant.
    WaitForClear,
}
/// Unaligned partial-word merge direction.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Default)]
#[repr(u8)]
pub enum Merge {
    #[default]
    /// `None` variant.
    None,
    /// `Left` variant.
    Left,
    /// `Right` variant.
    Right,
}
/// Hint address usage class.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Default)]
#[repr(u8)]
pub enum AddressUse {
    #[default]
    /// `None` variant.
    None,
    /// `Cache` variant.
    Cache,
    /// `Prefetch` variant.
    Prefetch,
}
/// Architectural barrier class.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Default)]
#[repr(u8)]
pub enum Barrier {
    #[default]
    /// `None` variant.
    None,
    /// `Execution` variant.
    Execution,
    /// `Memory` variant.
    Memory,
}

/// Additional MIPS16e2 semantics for normal completion. Use with
/// [super::super::access] for GPR masks and memory transfer upper bounds.
/// Cache operations and hints report an address use without assuming a
/// particular implementation's cache policy or data movement.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Default)]
pub struct Detail {
    /// Bitmask of conditionally written GPRs.
    pub conditional_gpr: u32,
    /// Condition governing `conditional_gpr`.
    pub condition: Condition,
    /// Register index tested by `condition`.
    pub condition_register: u8,
    /// Control register operation performed.
    pub control: Control,
    /// Target control or hardware register number.
    pub register: u8,
    /// COP0 selector field.
    pub select: u8,
    /// Linked/conditional reservation behavior.
    pub reservation: Reservation,
    /// Partial-word merge side (`Left`, `Right`, or `None`).
    pub merge: Merge,
    /// Merge byte count for each possible low two effective address bits.
    /// All four entries are zero for instructions without a merge operation.
    pub merge_bytes: [u8; 4],
    /// Non-data hint usage (`Cache`, `Prefetch`, or `None`).
    pub address_use: AddressUse,
    /// Encoded cache or prefetch hint value.
    pub hint: u8,
    /// Barrier kind (`Execution`, `Memory`, or `None`).
    pub barrier: Barrier,
    /// Encoded `sync` stype value.
    pub sync_type: u8,
    /// Guaranteed minimum data bytes read.
    pub minimum_read: u8,
    /// Guaranteed minimum data bytes written.
    pub minimum_written: u8,
}

pub(in crate::mips16) fn access(i: &Instruction<'_>, form: Form) -> Result<Access> {
    form.require(i.profile)?;
    let mut a = super::super::info::explicit(
        i,
        form.width(),
        matches!(form, SwGp | ShGp | SbGp | Sc | Swl | Swr),
    )?;
    if matches!(form, Movtn | MovtnZero | Movtz | MovtzZero) {
        a.gpr_read |= 1 << 24;
    }
    Ok(a)
}

/// Inspect an E2-specific record. Use `mips16::checked` after edits.
pub fn detail(i: &Instruction<'_>) -> Result<Detail> {
    check(i.profile, i.ip)?;
    let f = Form::from_code(i.code).ok_or(Error::Unsupported)?;
    let a = access(i, f)?;
    let mut d = Detail {
        minimum_read: a.memory_read,
        minimum_written: a.memory_written,
        ..Default::default()
    };
    let imm = |n: usize| match i.operands[n] {
        Imm(x) => u8::try_from(x).map_err(|_| Error::Range),
        _ => Err(Error::Operand),
    };
    match f {
        Movn | MovnZero | Movz | MovzZero | Movtn | MovtnZero | Movtz | MovtzZero => {
            d.conditional_gpr = a.gpr_written;
            d.condition = if matches!(f, Movn | MovnZero | Movtn | MovtnZero) {
                Condition::Nonzero
            } else {
                Condition::Zero
            };
            d.condition_register = if matches!(f, Movtn | MovtnZero | Movtz | MovtzZero) {
                24
            } else {
                let Reg(r) = i.operands[2] else {
                    return Err(Error::Operand);
                };
                u8::try_from(r).map_err(|_| Error::Operand)?
            };
        }
        Ll => d.reservation = Reservation::LoadLinked,
        Sc => {
            d.reservation = Reservation::StoreConditional;
            d.minimum_written = 0;
        }
        Pause => d.reservation = Reservation::WaitForClear,
        Ehb => d.barrier = Barrier::Execution,
        Sync => {
            d.barrier = Barrier::Memory;
            d.sync_type = imm(0)?;
        }
        Lwl | Lwr | Swl | Swr => {
            let left = matches!(f, Lwl | Swl);
            d.merge = if left { Merge::Left } else { Merge::Right };
            d.merge_bytes = if left == (i.profile.options & BIG_ENDIAN == 0) {
                [1, 2, 3, 4]
            } else {
                [4, 3, 2, 1]
            };
            if matches!(f, Lwl | Lwr) {
                d.minimum_read = 1;
            } else {
                d.minimum_written = 1;
            }
        }
        Pref | Cache => {
            d.address_use = if f == Cache {
                AddressUse::Cache
            } else {
                AddressUse::Prefetch
            };
            d.hint = imm(0)?;
        }
        Di | DiReg | Ei | EiReg | Dmt | DmtReg | Emt | EmtReg | Dvpe | DvpeReg | Evpe | EvpeReg => {
            d.control = Control::ReadWriteCp0;
            (d.register, d.select) = match f {
                Di | DiReg | Ei | EiReg => (12, 0),    // Status.IE
                Dmt | DmtReg | Emt | EmtReg => (1, 1), // VPEControl.TE
                _ => (0, 1),                           // MVPControl.EVP
            };
        }
        Mfc0 | Mtc0 | Rdhwr => {
            let Index(r) = i.operands[1] else {
                return Err(Error::Operand);
            };
            d.register = u8::try_from(r).map_err(|_| Error::Range)?;
            if f == Rdhwr {
                d.control = Control::ReadHardware;
            } else {
                d.control = if f == Mfc0 {
                    Control::ReadCp0
                } else {
                    Control::WriteCp0
                };
                d.select = imm(2)?;
            }
        }
        _ => {}
    }
    Ok(d)
}
