//! RISC-V register IDs, ABI aliases, and CSR names.
//!
//! General-purpose integer registers `x0`..`x31` occupy IDs `0..=31`.
//! Floating-point registers `f0`..`f31` occupy IDs `32..=63`.
//! In [`varcha_core::Memory`], `base` always holds the architectural GPR ID
//! `0..=31` (including `0` for `x0`/`zero`) for RISC-V loads, stores, and
//! atomics.

/// Integer register `x0` (`zero`).
pub const REG_X0: u16 = 0;
/// Integer register `x1` (`ra`).
pub const REG_X1: u16 = 1;
/// Integer register `x2` (`sp`).
pub const REG_X2: u16 = 2;
/// Integer register `x3` (`gp`).
pub const REG_X3: u16 = 3;
/// Integer register `x4` (`tp`).
pub const REG_X4: u16 = 4;
/// Integer register `x5` (`t0`).
pub const REG_X5: u16 = 5;
/// Integer register `x6` (`t1`).
pub const REG_X6: u16 = 6;
/// Integer register `x7` (`t2`).
pub const REG_X7: u16 = 7;
/// Integer register `x8` (`s0` / `fp`).
pub const REG_X8: u16 = 8;
/// Integer register `x9` (`s1`).
pub const REG_X9: u16 = 9;
/// Integer register `x10` (`a0`).
pub const REG_X10: u16 = 10;
/// Integer register `x11` (`a1`).
pub const REG_X11: u16 = 11;
/// Integer register `x12` (`a2`).
pub const REG_X12: u16 = 12;
/// Integer register `x13` (`a3`).
pub const REG_X13: u16 = 13;
/// Integer register `x14` (`a4`).
pub const REG_X14: u16 = 14;
/// Integer register `x15` (`a5`).
pub const REG_X15: u16 = 15;
/// Integer register `x16` (`a6`).
pub const REG_X16: u16 = 16;
/// Integer register `x17` (`a7`).
pub const REG_X17: u16 = 17;
/// Integer register `x18` (`s2`).
pub const REG_X18: u16 = 18;
/// Integer register `x19` (`s3`).
pub const REG_X19: u16 = 19;
/// Integer register `x20` (`s4`).
pub const REG_X20: u16 = 20;
/// Integer register `x21` (`s5`).
pub const REG_X21: u16 = 21;
/// Integer register `x22` (`s6`).
pub const REG_X22: u16 = 22;
/// Integer register `x23` (`s7`).
pub const REG_X23: u16 = 23;
/// Integer register `x24` (`s8`).
pub const REG_X24: u16 = 24;
/// Integer register `x25` (`s9`).
pub const REG_X25: u16 = 25;
/// Integer register `x26` (`s10`).
pub const REG_X26: u16 = 26;
/// Integer register `x27` (`s11`).
pub const REG_X27: u16 = 27;
/// Integer register `x28` (`t3`).
pub const REG_X28: u16 = 28;
/// Integer register `x29` (`t4`).
pub const REG_X29: u16 = 29;
/// Integer register `x30` (`t5`).
pub const REG_X30: u16 = 30;
/// Integer register `x31` (`t6`).
pub const REG_X31: u16 = 31;

/// ABI alias for `x0`.
pub const REG_ZERO: u16 = REG_X0;
/// ABI alias for `x1` (return address).
pub const REG_RA: u16 = REG_X1;
/// ABI alias for `x2` (stack pointer).
pub const REG_SP: u16 = REG_X2;
/// ABI alias for `x3` (global pointer).
pub const REG_GP: u16 = REG_X3;
/// ABI alias for `x4` (thread pointer).
pub const REG_TP: u16 = REG_X4;
/// ABI alias for `x5`.
pub const REG_T0: u16 = REG_X5;
/// ABI alias for `x6`.
pub const REG_T1: u16 = REG_X6;
/// ABI alias for `x7`.
pub const REG_T2: u16 = REG_X7;
/// ABI alias for `x8` (saved register / frame pointer).
pub const REG_S0: u16 = REG_X8;
/// ABI alias for `x8` (frame pointer).
pub const REG_FP: u16 = REG_X8;
/// ABI alias for `x9`.
pub const REG_S1: u16 = REG_X9;
/// ABI alias for `x10`.
pub const REG_A0: u16 = REG_X10;
/// ABI alias for `x11`.
pub const REG_A1: u16 = REG_X11;
/// ABI alias for `x12`.
pub const REG_A2: u16 = REG_X12;
/// ABI alias for `x13`.
pub const REG_A3: u16 = REG_X13;
/// ABI alias for `x14`.
pub const REG_A4: u16 = REG_X14;
/// ABI alias for `x15`.
pub const REG_A5: u16 = REG_X15;
/// ABI alias for `x16`.
pub const REG_A6: u16 = REG_X16;
/// ABI alias for `x17`.
pub const REG_A7: u16 = REG_X17;
/// ABI alias for `x18`.
pub const REG_S2: u16 = REG_X18;
/// ABI alias for `x19`.
pub const REG_S3: u16 = REG_X19;
/// ABI alias for `x20`.
pub const REG_S4: u16 = REG_X20;
/// ABI alias for `x21`.
pub const REG_S5: u16 = REG_X21;
/// ABI alias for `x22`.
pub const REG_S6: u16 = REG_X22;
/// ABI alias for `x23`.
pub const REG_S7: u16 = REG_X23;
/// ABI alias for `x24`.
pub const REG_S8: u16 = REG_X24;
/// ABI alias for `x25`.
pub const REG_S9: u16 = REG_X25;
/// ABI alias for `x26`.
pub const REG_S10: u16 = REG_X26;
/// ABI alias for `x27`.
pub const REG_S11: u16 = REG_X27;
/// ABI alias for `x28`.
pub const REG_T3: u16 = REG_X28;
/// ABI alias for `x29`.
pub const REG_T4: u16 = REG_X29;
/// ABI alias for `x30`.
pub const REG_T5: u16 = REG_X30;
/// ABI alias for `x31`.
pub const REG_T6: u16 = REG_X31;

/// Base ID for floating-point registers `f0`..`f31` (`32..=63`).
pub const REG_F0: u16 = 32;
/// Floating-point register `f1` (`ft1`).
pub const REG_F1: u16 = 33;
/// Floating-point register `f2` (`ft2`).
pub const REG_F2: u16 = 34;
/// Floating-point register `f3` (`ft3`).
pub const REG_F3: u16 = 35;
/// Floating-point register `f4` (`ft4`).
pub const REG_F4: u16 = 36;
/// Floating-point register `f5` (`ft5`).
pub const REG_F5: u16 = 37;
/// Floating-point register `f6` (`ft6`).
pub const REG_F6: u16 = 38;
/// Floating-point register `f7` (`ft7`).
pub const REG_F7: u16 = 39;
/// Floating-point register `f8` (`fs0`).
pub const REG_F8: u16 = 40;
/// Floating-point register `f9` (`fs1`).
pub const REG_F9: u16 = 41;
/// Floating-point register `f10` (`fa0`).
pub const REG_F10: u16 = 42;
/// Floating-point register `f11` (`fa1`).
pub const REG_F11: u16 = 43;
/// Floating-point register `f12` (`fa2`).
pub const REG_F12: u16 = 44;
/// Floating-point register `f13` (`fa3`).
pub const REG_F13: u16 = 45;
/// Floating-point register `f14` (`fa4`).
pub const REG_F14: u16 = 46;
/// Floating-point register `f15` (`fa5`).
pub const REG_F15: u16 = 47;
/// Floating-point register `f16` (`fa6`).
pub const REG_F16: u16 = 48;
/// Floating-point register `f17` (`fa7`).
pub const REG_F17: u16 = 49;
/// Floating-point register `f18` (`fs2`).
pub const REG_F18: u16 = 50;
/// Floating-point register `f19` (`fs3`).
pub const REG_F19: u16 = 51;
/// Floating-point register `f20` (`fs4`).
pub const REG_F20: u16 = 52;
/// Floating-point register `f21` (`fs5`).
pub const REG_F21: u16 = 53;
/// Floating-point register `f22` (`fs6`).
pub const REG_F22: u16 = 54;
/// Floating-point register `f23` (`fs7`).
pub const REG_F23: u16 = 55;
/// Floating-point register `f24` (`fs8`).
pub const REG_F24: u16 = 56;
/// Floating-point register `f25` (`fs9`).
pub const REG_F25: u16 = 57;
/// Floating-point register `f26` (`fs10`).
pub const REG_F26: u16 = 58;
/// Floating-point register `f27` (`fs11`).
pub const REG_F27: u16 = 59;
/// Floating-point register `f28` (`ft8`).
pub const REG_F28: u16 = 60;
/// Floating-point register `f29` (`ft9`).
pub const REG_F29: u16 = 61;
/// Floating-point register `f30` (`ft10`).
pub const REG_F30: u16 = 62;
/// Floating-point register `f31` (`ft11`).
pub const REG_F31: u16 = 63;

/// FP ABI alias for `f0`.
pub const REG_FT0: u16 = REG_F0;
/// FP ABI alias for `f1`.
pub const REG_FT1: u16 = REG_F1;
/// FP ABI alias for `f2`.
pub const REG_FT2: u16 = REG_F2;
/// FP ABI alias for `f3`.
pub const REG_FT3: u16 = REG_F3;
/// FP ABI alias for `f4`.
pub const REG_FT4: u16 = REG_F4;
/// FP ABI alias for `f5`.
pub const REG_FT5: u16 = REG_F5;
/// FP ABI alias for `f6`.
pub const REG_FT6: u16 = REG_F6;
/// FP ABI alias for `f7`.
pub const REG_FT7: u16 = REG_F7;
/// FP ABI alias for `f8`.
pub const REG_FS0: u16 = REG_F8;
/// FP ABI alias for `f9`.
pub const REG_FS1: u16 = REG_F9;
/// FP ABI alias for `f10`.
pub const REG_FA0: u16 = REG_F10;
/// FP ABI alias for `f11`.
pub const REG_FA1: u16 = REG_F11;
/// FP ABI alias for `f12`.
pub const REG_FA2: u16 = REG_F12;
/// FP ABI alias for `f13`.
pub const REG_FA3: u16 = REG_F13;
/// FP ABI alias for `f14`.
pub const REG_FA4: u16 = REG_F14;
/// FP ABI alias for `f15`.
pub const REG_FA5: u16 = REG_F15;
/// FP ABI alias for `f16`.
pub const REG_FA6: u16 = REG_F16;
/// FP ABI alias for `f17`.
pub const REG_FA7: u16 = REG_F17;
/// FP ABI alias for `f18`.
pub const REG_FS2: u16 = REG_F18;
/// FP ABI alias for `f19`.
pub const REG_FS3: u16 = REG_F19;
/// FP ABI alias for `f20`.
pub const REG_FS4: u16 = REG_F20;
/// FP ABI alias for `f21`.
pub const REG_FS5: u16 = REG_F21;
/// FP ABI alias for `f22`.
pub const REG_FS6: u16 = REG_F22;
/// FP ABI alias for `f23`.
pub const REG_FS7: u16 = REG_F23;
/// FP ABI alias for `f24`.
pub const REG_FS8: u16 = REG_F24;
/// FP ABI alias for `f25`.
pub const REG_FS9: u16 = REG_F25;
/// FP ABI alias for `f26`.
pub const REG_FS10: u16 = REG_F26;
/// FP ABI alias for `f27`.
pub const REG_FS11: u16 = REG_F27;
/// FP ABI alias for `f28`.
pub const REG_FT8: u16 = REG_F28;
/// FP ABI alias for `f29`.
pub const REG_FT9: u16 = REG_F29;
/// FP ABI alias for `f30`.
pub const REG_FT10: u16 = REG_F30;
/// FP ABI alias for `f31`.
pub const REG_FT11: u16 = REG_F31;

#[cfg(feature = "format")]
pub(crate) const GPR_ABI: [&str; 32] = [
    "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "s1", "a0", "a1", "a2", "a3", "a4",
    "a5", "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11", "t3", "t4",
    "t5", "t6",
];

#[cfg(feature = "format")]
pub(crate) const GPR_RAW: [&str; 32] = [
    "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14",
    "x15", "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27",
    "x28", "x29", "x30", "x31",
];

#[cfg(feature = "format")]
pub(crate) const FPR_ABI: [&str; 32] = [
    "ft0", "ft1", "ft2", "ft3", "ft4", "ft5", "ft6", "ft7", "fs0", "fs1", "fa0", "fa1", "fa2",
    "fa3", "fa4", "fa5", "fa6", "fa7", "fs2", "fs3", "fs4", "fs5", "fs6", "fs7", "fs8", "fs9",
    "fs10", "fs11", "ft8", "ft9", "ft10", "ft11",
];

#[cfg(feature = "format")]
pub(crate) const FPR_RAW: [&str; 32] = [
    "f0", "f1", "f2", "f3", "f4", "f5", "f6", "f7", "f8", "f9", "f10", "f11", "f12", "f13", "f14",
    "f15", "f16", "f17", "f18", "f19", "f20", "f21", "f22", "f23", "f24", "f25", "f26", "f27",
    "f28", "f29", "f30", "f31",
];

/// Return the display name for a register ID (`0..=63`).
///
/// When `abi` is `true`, returns ABI names (`zero`, `ra`, `sp`, ..., `fa0`);
/// otherwise returns architectural names (`x0`..`x31`, `f0`..`f31`).
#[cfg(feature = "format")]
pub fn reg_name(reg: u16, abi: bool) -> Option<&'static str> {
    match reg {
        0..=31 => Some(if abi { GPR_ABI } else { GPR_RAW }[reg as usize]),
        32..=63 => Some(if abi { FPR_ABI } else { FPR_RAW }[(reg - 32) as usize]),
        _ => None,
    }
}

/// Return the standard RISC-V CSR name for well-known 12-bit CSR numbers.
#[cfg(feature = "format")]
pub fn csr_name(csr: u32) -> Option<&'static str> {
    Some(match csr {
        // Unprivileged floating-point CSRs
        0x001 => "fflags",
        0x002 => "frm",
        0x003 => "fcsr",
        // Unprivileged counters/timers
        0xc00 => "cycle",
        0xc01 => "time",
        0xc02 => "instret",
        0xc80 => "cycleh",
        0xc81 => "timeh",
        0xc82 => "instreth",
        // Supervisor CSRs
        0x100 => "sstatus",
        0x104 => "sie",
        0x105 => "stvec",
        0x106 => "scounteren",
        0x10a => "senvcfg",
        0x140 => "sscratch",
        0x141 => "sepc",
        0x142 => "scause",
        0x143 => "stval",
        0x144 => "sip",
        0x180 => "satp",
        // Machine CSRs
        0x300 => "mstatus",
        0x301 => "misa",
        0x302 => "medeleg",
        0x303 => "mideleg",
        0x304 => "mie",
        0x305 => "mtvec",
        0x306 => "mcounteren",
        0x310 => "mstatush",
        0x340 => "mscratch",
        0x341 => "mepc",
        0x342 => "mcause",
        0x343 => "mtval",
        0x344 => "mip",
        0x30a => "menvcfg",
        0x31a => "menvcfgh",
        0xb00 => "mcycle",
        0xb02 => "minstret",
        0xb80 => "mcycleh",
        0xb82 => "minstreth",
        0xf11 => "mvendorid",
        0xf12 => "marchid",
        0xf13 => "mimpid",
        0xf14 => "mhartid",
        0xf15 => "mconfigptr",
        // Debug CSRs
        0x7b0 => "dcsr",
        0x7b1 => "dpc",
        0x7b2 => "dscratch0",
        0x7b3 => "dscratch1",
        _ => return None,
    })
}
