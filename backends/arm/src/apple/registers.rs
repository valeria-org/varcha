//! Symbolic Apple system register selectors. The underlying operand stays a
//! packed A64 system::Register in every profile.
use super::system::Register;

const fn selector(op1: u16, crm: u16, op2: u16) -> Register {
    // All selectors in this inventory have op0=3 and CRn=15.
    assert!(op1 < 8 && crm < 16 && op2 < 8);
    Register::from_id(0xc780 | op1 << 11 | crm << 3 | op2).unwrap()
}

/// Apple M1 selectors with a shared MRS and MSR spelling, in selector order.
/// See [M1_MRS_REGISTERS] for aliases supported in the read direction only.
/// Access rights depend on core, privilege and machine state.
/// See the Arm guide for the XNU, Linux and m1n1 evidence for each group.
pub const M1_REGISTERS: &[(Register, &str)] = &[
    // The union of the T6001 Firestorm and Icestorm initialization paths.
    (selector(0, 0, 0), "hid0"),
    (selector(0, 1, 0), "hid1"),
    (selector(0, 1, 2), "ehid20"),
    (selector(0, 1, 3), "hid21"),
    (selector(0, 3, 0), "hid3"),
    (selector(0, 4, 0), "hid4"),
    (selector(0, 4, 1), "ehid4"),
    (selector(0, 5, 0), "hid5"),
    (selector(0, 7, 0), "hid7"),
    (selector(0, 9, 0), "hid9"),
    (selector(0, 9, 1), "ehid9"),
    (selector(0, 10, 1), "ehid10"),
    (selector(0, 11, 0), "hid11"),
    (selector(0, 11, 2), "hid18"),
    (selector(0, 14, 0), "hid13"),
    (selector(0, 15, 0), "hid14"),
    (selector(0, 15, 2), "hid16"),
    // PMU control, event selection, status and fixed/programmed counters.
    (selector(1, 0, 0), "pmcr0_el1"),
    (selector(1, 1, 0), "pmcr1_el1"),
    (selector(1, 2, 0), "pmcr2_el1"),
    (selector(1, 3, 0), "pmcr3_el1"),
    (selector(1, 4, 0), "pmcr4_el1"),
    (selector(1, 5, 0), "pmesr0_el1"),
    (selector(1, 6, 0), "pmesr1_el1"),
    (selector(1, 7, 2), "pmcr1_el12"),
    (selector(1, 13, 0), "pmsr_el1"),
    (selector(2, 0, 0), "pmc0_el1"),
    (selector(2, 1, 0), "pmc1_el1"),
    (selector(2, 2, 0), "pmc2_el1"),
    (selector(2, 3, 0), "pmc3_el1"),
    (selector(2, 4, 0), "pmc4_el1"),
    (selector(2, 5, 0), "pmc5_el1"),
    (selector(2, 6, 0), "pmc6_el1"),
    (selector(2, 7, 0), "pmc7_el1"),
    // XNU and Linux skip CRm=8.
    (selector(2, 9, 0), "pmc8_el1"),
    (selector(2, 10, 0), "pmc9_el1"),
    (selector(3, 8, 0), "l2c_err_sts"),
    (selector(4, 1, 4), "amx_ctl_el1"),
    (selector(4, 5, 0), "amx_ctx_el1"),
    (selector(4, 10, 4), "siq_cfg_el1"),
    (selector(5, 0, 0), "ipi_rr_local_el1"),
    (selector(5, 0, 1), "ipi_rr_global_el1"),
    (selector(5, 1, 1), "ipi_sr_el1"),
    (selector(5, 3, 1), "ipi_cr_el1"),
    (selector(5, 4, 0), "acc_cfg"),
    (selector(5, 5, 0), "cyc_ovrd"),
    (selector(5, 6, 0), "acc_ovrd"),
];

/// Error reporting selectors with evidence for MRS. Keep MSR numeric.
/// The E_ variants occur on Icestorm, their counterparts on Firestorm.
/// See the Arm guide for the separate L2C status register and its MSR use.
pub const M1_MRS_REGISTERS: &[(Register, &str)] = &[
    (selector(3, 0, 0), "lsu_err_sts"),
    (selector(3, 2, 0), "e_lsu_err_sts"),
    (selector(3, 9, 0), "l2c_err_adr"),
    (selector(3, 10, 0), "l2c_err_inf"),
    (selector(4, 0, 0), "fed_err_sts"),
    (selector(4, 0, 2), "e_fed_err_sts"),
    (selector(6, 0, 0), "mmu_err_sts"),
    (selector(6, 2, 0), "e_mmu_err_sts"),
];

pub(crate) fn name(reg: Register, read: bool) -> Option<&'static str> {
    // Every selector in both inventories has op0=3 and CRn=15.
    if reg.id() & 0xc780 != 0xc780 {
        return None;
    }
    let lookup = |entries: &'static [(Register, &str)]| {
        let n = entries
            .binary_search_by_key(&reg.id(), |(r, _)| r.id())
            .ok()?;
        Some(entries[n].1)
    };
    lookup(M1_REGISTERS).or_else(|| if read { lookup(M1_MRS_REGISTERS) } else { None })
}

/// Resolve an Apple M1 alias regardless of direction, ignoring ASCII case.
/// For a checked symbolic transfer use [Register::from_name] with the
/// selected profile and the requested direction.
/// The returned selector is an ordinary architectural operand, so changing
/// the profile never changes its bits.
pub fn register(alias: &str) -> Option<Register> {
    M1_REGISTERS
        .iter()
        .chain(M1_MRS_REGISTERS)
        .find(|(_, n)| n.eq_ignore_ascii_case(alias))
        .map(|&(reg, _)| reg)
}
