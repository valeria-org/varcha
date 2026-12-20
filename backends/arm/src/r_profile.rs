//! Armv8-R AArch32 DDI0568A.b barrier semantics (B1.1.3, D2.1, D2.2).
//!
//! [crate::A32_R] and [crate::THUMB_R] select the instruction set. The
//! preferred DFB alias keeps the raw DSB selector 12 in operand zero.
//! The caller supplies the execution context when interpreting a barrier.
//! Decoding does not imply that the instruction will execute.

use super::*;

/// A data barrier before applying the current exception level.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Kind {
    /// Data memory barrier (`DMB`).
    Dmb = 0,
    /// Data synchronization barrier (`DSB`).
    Dsb = 1,
    /// Armv8-R full barrier alias (`DFB`).
    Dfb = 2,
}

/// Shareability domain after any HCR.BSU strengthening.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Domain {
    /// Non-shareable domain.
    NonShareable = 0,
    /// Inner shareable domain.
    InnerShareable = 1,
    /// Outer shareable domain.
    OuterShareable = 2,
    /// Full-system domain.
    FullSystem = 3,
}

/// Required access types from D2.1.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Access {
    /// Orders reads/loads only.
    Reads = 1,
    /// Orders writes/stores only.
    Writes = 2,
    /// Orders both reads and writes.
    All = 3,
}

/// Scope of ordering independent of the shareability domain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Scope {
    /// EL0 and EL1 accesses in the same VMID.
    SameVmid = 0,
    /// Only accesses from EL2.
    El2 = 1,
    /// All exception levels and VMIDs.
    All = 2,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Decoded Armv8-R barrier descriptor.
pub struct Barrier {
    /// DFB remains identifiable even where it behaves as DSB SY.
    pub kind: Kind,
    /// Original four-bit encoding, including reserved values.
    pub option: u8,
    /// The option is architecturally reserved.
    pub reserved: bool,
    /// Support for this particular option is implementation-defined.
    pub optional: bool,
    /// Shareability domain.
    pub domain: Domain,
    /// Memory access types ordered by the barrier.
    pub access: Access,
    /// Barrier kind (`DMB`, `DSB` or `DFB`).
    pub scope: Scope,
}

/// Interpret a DMB, DSB or DFB in the caller's context. Supply the current
/// exception level (0, 1 or 2), HCR.BSU (0..=3) and whether this implementation
/// supports the selected optional barrier. Mandatory SY and DFB ignore
/// `implemented`. Reserved or unsupported options execute with SY semantics.
///
/// This only describes ordering if a predicated instruction executes.
pub fn barrier(i: &Instruction<'_>, el: u8, hcr_bsu: u8, implemented: bool) -> Result<Barrier> {
    use Domain::*;
    if i.profile.extensions_1 & R_PROFILE == 0 {
        return Err(Error::Profile);
    }
    check_profile(i.profile)?;
    let op = control32::Op::of(i).ok_or(Error::Unsupported)?;
    let dsb = match op.name() {
        "dmb" => false,
        "dsb" => true,
        _ => return Err(Error::Unsupported),
    };
    let [Imm(n @ 0..=15)] = i.operands() else {
        return Err(Error::Operand);
    };
    if el > 2 || hcr_bsu > 3 {
        return Err(Error::Range);
    }
    let option = *n as u8;
    let kind = if !dsb {
        Kind::Dmb
    } else if option == 12 {
        Kind::Dfb
    } else {
        Kind::Dsb
    };
    let reserved = option & 3 == 0 && kind != Kind::Dfb;
    let optional = option != 15 && kind != Kind::Dfb && !reserved;
    let effective = if optional && implemented { option } else { 15 };
    let mut domain = match effective >> 2 {
        0 => OuterShareable,
        1 => NonShareable,
        2 => InnerShareable,
        _ => FullSystem,
    };
    let access = match effective & 3 {
        1 => Access::Reads,
        2 => Access::Writes,
        _ => Access::All,
    };
    let scope = if el < 2 {
        domain = match hcr_bsu {
            1 if domain == NonShareable => InnerShareable,
            2 if domain != FullSystem => OuterShareable,
            3 => FullSystem,
            _ => domain,
        };
        Scope::SameVmid
    } else if kind == Kind::Dfb {
        Scope::All
    } else {
        Scope::El2
    };
    Ok(Barrier {
        kind,
        option,
        reserved,
        optional,
        domain,
        access,
        scope,
    })
}
