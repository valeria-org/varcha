//! RISC-V (`RV32` / `RV64`) decoder, encoder, formatter, and assembler.
//!
//! Stub crate established by the workspace foundation commit before the
//! explicit RISC-V implementation lands.
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use varcha_core::{Error, Profile, Result, Target};

/// Default `RV64GC` profile.
pub const DEFAULT: Profile = Profile::new(Target::Riscv, 64);

/// Validate a RISC-V profile.
pub fn check_profile(profile: Profile) -> Result<()> {
    if profile.target != Target::Riscv {
        return Err(Error::Unsupported);
    }
    if !matches!(profile.mode, 32 | 64) {
        return Err(Error::Profile);
    }
    Ok(())
}
