//! RISC-V (`RV32` / `RV64`) decoder, encoder, formatter, and assembler.
//!
//! Covers base `RV32I` / `RV64I`, standard `M`, `A`, `F`, `D`, `Q`, `C`,
//! `Zicsr`, `Zifencei`, `Zca`, `Zcf`, `Zcd`, `Zcb`, `Zba`, `Zbb`, `Zbc`,
//! `Zbs`, `Zicond`, `Zawrs`, `Zfh`, `Zfa`, `Zbkb`, `Zbkc`, `Zbkx`, `Zknd`,
//! `Zkne`, `Zknh`, `Zksed`, `Zksh`, and privileged instructions.
//!
//! Zero heap allocation, zero third-party dependencies, zero generated tables,
//! and `#![forbid(unsafe_code)]`.
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use varcha_core::{Error, Instruction, Profile, Result, State, Target, require};

mod codec;
mod compact;
#[cfg(feature = "format")]
mod format;
mod forms;
#[cfg(feature = "info")]
mod info;
mod inst;
mod regs;
#[cfg(feature = "asm")]
mod select;

pub use compact::{CompactDecoder, CompactInstruction};
#[cfg(feature = "format")]
pub use format::{format, render};
pub use forms::{ALL_FORMS, Form};
#[cfg(feature = "info")]
pub use info::{Effect, effects};
#[cfg(feature = "info")]
pub use inst::effect_inst;
#[cfg(feature = "encode")]
pub use inst::encode_inst;
#[cfg(feature = "format")]
pub use inst::format_inst;
pub use inst::{Inst, effects_inst};
pub use regs::*;
#[cfg(feature = "asm")]
pub use select::{auipc_addi, auipc_jalr, select};

/// Profile extension bits in [`varcha_core::Profile::extensions`].
pub mod ext {
    /// Integer multiplication and division (`M`).
    pub const M: u64 = 1 << 0;
    /// Atomic instructions (`A`).
    pub const A: u64 = 1 << 1;
    /// Single-precision floating-point (`F`).
    pub const F: u64 = 1 << 2;
    /// Double-precision floating-point (`D`).
    pub const D: u64 = 1 << 3;
    /// Quad-precision floating-point (`Q`).
    pub const Q: u64 = 1 << 4;
    /// Compressed instructions (`C`, implying `Zca`, plus `Zcf` on RV32 with `F` and `Zcd` with `D`).
    pub const C: u64 = 1 << 5;
    /// Control and status register instructions (`Zicsr`).
    pub const ZICSR: u64 = 1 << 6;
    /// Instruction-fetch fence (`Zifencei`).
    pub const ZIFENCEI: u64 = 1 << 7;
    /// Compressed integer instructions excluding FP loads/stores (`Zca`).
    pub const ZCA: u64 = 1 << 8;
    /// Compressed single-precision FP loads/stores on RV32 (`Zcf`).
    pub const ZCF: u64 = 1 << 9;
    /// Compressed double-precision FP loads/stores (`Zcd`).
    pub const ZCD: u64 = 1 << 10;
    /// Additional compressed byte/halfword/bit/multiply instructions (`Zcb`).
    pub const ZCB: u64 = 1 << 11;
    /// Address generation bit-manipulation (`Zba`).
    pub const ZBA: u64 = 1 << 12;
    /// Basic bit-manipulation (`Zbb`).
    pub const ZBB: u64 = 1 << 13;
    /// Carry-less multiplication (`Zbc`).
    pub const ZBC: u64 = 1 << 14;
    /// Single-bit instructions (`Zbs`).
    pub const ZBS: u64 = 1 << 15;
    /// Integer conditional operations (`Zicond`).
    pub const ZICOND: u64 = 1 << 16;
    /// Wait-on-reservation-set (`Zawrs`).
    pub const ZAWRS: u64 = 1 << 17;
    /// Half-precision floating-point (`Zfh`).
    pub const ZFH: u64 = 1 << 18;
    /// Additional floating-point instructions (`Zfa`).
    pub const ZFA: u64 = 1 << 19;
    /// Bit-manipulation for cryptography (`Zbkb`).
    pub const ZBKB: u64 = 1 << 20;
    /// Carry-less multiplication for cryptography (`Zbkc`).
    pub const ZBKC: u64 = 1 << 21;
    /// Crossbar permutation instructions (`Zbkx`).
    pub const ZBKX: u64 = 1 << 22;
    /// NIST suite AES decryption (`Zknd`).
    pub const ZKND: u64 = 1 << 23;
    /// NIST suite AES encryption (`Zkne`).
    pub const ZKNE: u64 = 1 << 24;
    /// NIST suite hash functions (`Zknh`).
    pub const ZKNH: u64 = 1 << 25;
    /// ShangMi SM4 cipher (`Zksed`).
    pub const ZKSED: u64 = 1 << 26;
    /// ShangMi SM3 hash (`Zksh`).
    pub const ZKSH: u64 = 1 << 27;

    /// Standard `G` extension set (`M | A | F | D | ZICSR | ZIFENCEI`).
    pub const G: u64 = M | A | F | D | ZICSR | ZIFENCEI;
    /// Standard `GC` extension set (`G | C`).
    pub const GC: u64 = G | C;
    /// Extension bits of [`crate::DEFAULT`]: [`GC`].
    pub const DEFAULT: u64 = GC;
    /// Every accepted RISC-V bit of `Profile::extensions`.
    pub const MASK: u64 = (1u64 << 28) - 1;
}

/// Profile option bits in [`varcha_core::Profile::options`].
pub mod opt {
    /// Reject instructions whose extension is absent from
    /// [`varcha_core::Profile::extensions`] instead of decoding structurally
    /// with `available = false`.
    pub const STRICT: u64 = 1 << 0;
    /// Emit canonical base/compressed mnemonics and `xN`/`fN` register names
    /// when formatting instead of ABI names and pseudo/alias forms.
    pub const NO_ALIASES: u64 = 1 << 1;
    /// The `Profile::options` bits of [`crate::DEFAULT`]: none.
    pub const DEFAULT: u64 = 0;
    /// Every accepted RISC-V bit of `Profile::options`.
    pub const MASK: u64 = STRICT | NO_ALIASES;
}

/// Atomic acquire (`aq`) modifier bit on [`Instruction::modifiers`].
pub const MOD_AQ: u64 = 1 << 0;
/// Atomic release (`rl`) modifier bit on [`Instruction::modifiers`].
pub const MOD_RL: u64 = 1 << 1;
/// Set when an explicit FP rounding mode is present in [`MOD_RM_MASK`].
pub const MOD_RM_PRESENT: u64 = 1 << 2;
/// Shift of the 3-bit FP rounding mode field in [`Instruction::modifiers`].
pub const MOD_RM_SHIFT: u32 = 3;
/// Mask of the 3-bit FP rounding mode field (`0=rne, 1=rtz, 2=rdn, 3=rup, 4=rmm, 7=dyn`).
pub const MOD_RM_MASK: u64 = 0b111 << MOD_RM_SHIFT;
/// Set when an instruction uses a 16-bit compressed encoding.
pub const MOD_COMPRESSED: u64 = 1 << 6;
/// Shift of the 4-bit `fence` `fm` mode field in [`Instruction::modifiers`].
pub const MOD_FENCE_FM_SHIFT: u32 = 7;
/// Mask of the 4-bit `fence` `fm` mode field in [`Instruction::modifiers`].
pub const MOD_FENCE_FM_MASK: u64 = 0b1111 << MOD_FENCE_FM_SHIFT;

/// Base `RV32I` profile with no extensions enabled.
pub const RV32I: Profile = Profile::new(Target::Riscv, 32);
/// `RV32GC` profile (`RV32IMAFDC_Zicsr_Zifencei`).
pub const RV32: Profile = Profile::new(Target::Riscv, 32).with_extensions(ext::GC);
/// Base `RV64I` profile with no extensions enabled.
pub const RV64I: Profile = Profile::new(Target::Riscv, 64);
/// `RV64GC` profile (`RV64IMAFDC_Zicsr_Zifencei`).
pub const RV64: Profile = Profile::new(Target::Riscv, 64).with_extensions(ext::GC);
/// Default `RV64GC` profile.
pub const DEFAULT: Profile = RV64;

/// Validate a RISC-V profile independently of input bytes.
///
/// Returns [`Error::Unsupported`] for a non-RISC-V target and
/// [`Error::Profile`] for an invalid mode, unknown extension bit, or unknown
/// option bit.
pub fn check_profile(profile: Profile) -> Result<()> {
    if profile.target != Target::Riscv {
        return Err(Error::Unsupported);
    }
    if !matches!(profile.mode, 32 | 64)
        || profile.extensions & !ext::MASK != 0
        || profile.extensions_1 != 0
        || profile.extensions_2 != 0
        || profile.options & !opt::MASK != 0
    {
        return Err(Error::Profile);
    }
    Ok(())
}

#[inline]
pub(crate) const fn ip_align_mask(profile: &Profile) -> u64 {
    let any_c = profile.extensions & (ext::C | ext::ZCA | ext::ZCF | ext::ZCD | ext::ZCB) != 0;
    if profile.options & opt::STRICT != 0 && !any_c {
        3
    } else {
        1
    }
}

#[inline]
pub(crate) const fn ip_bad_mask(profile: &Profile) -> u64 {
    let align = ip_align_mask(profile);
    if profile.mode == 32 {
        (!0xffff_ffffu64) | align
    } else {
        align
    }
}

#[cold]
#[inline(never)]
pub(crate) fn cold_ip_err(mode: u8, ip: u64) -> Error {
    if mode == 32 && ip > u32::MAX as u64 {
        Error::Range
    } else {
        Error::Alignment
    }
}

#[cold]
#[inline(never)]
pub(crate) fn cold_fetch_short(bytes: &[u8], final_input: bool) -> Result<(u32, usize)> {
    require(bytes, 2, final_input)?;
    let lo = u16::from_le_bytes([bytes[0], bytes[1]]);
    if lo & 3 != 3 {
        return Ok((u32::from(lo), 2));
    }
    if lo & 0x1c == 0x1c {
        return Err(Error::Unsupported);
    }
    require(bytes, 4, final_input)?;
    let word = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    Ok((word, 4))
}

#[inline(always)]
pub(crate) fn fetch_word_checked(
    profile: &Profile,
    bytes: &[u8],
    ip: u64,
    final_input: bool,
) -> Result<(u32, usize)> {
    if (ip & ip_bad_mask(profile)) != 0 {
        return Err(cold_ip_err(profile.mode as u8, ip));
    }
    if let Some(chunk4) = bytes.first_chunk::<4>() {
        let raw = u32::from_le_bytes(*chunk4);
        if (raw & 3) != 3 {
            return Ok((raw & 0xffff, 2));
        }
        if (raw & 0x1c) == 0x1c {
            return Err(Error::Unsupported);
        }
        return Ok((raw, 4));
    }
    cold_fetch_short(bytes, final_input)
}

pub(crate) fn fetch_word(
    profile: Profile,
    bytes: &[u8],
    ip: u64,
    final_input: bool,
) -> Result<(u32, usize)> {
    check_profile(profile)?;
    fetch_word_checked(&profile, bytes, ip, final_input)
}

/// Decode one 16-bit or 32-bit RISC-V instruction from `bytes` at `ip`.
///
/// When `final_input` is `false`, incomplete inputs return
/// [`Error::NeedMore`]; when `true`, they return [`Error::Truncated`].
/// Under default options, structurally valid instructions outside
/// [`Profile::extensions`] decode with `available = false`; when
/// [`opt::STRICT`] is set, they fail with [`Error::Profile`].
pub fn decode(
    profile: Profile,
    bytes: &[u8],
    ip: u64,
    state: State,
    final_input: bool,
) -> Result<(Instruction<'_>, State)> {
    let (word, len) = fetch_word(profile, bytes, ip, final_input)?;
    let dec = codec::decode_word(&profile, ip, word, len)?;
    Ok((codec::populate(profile, ip, &bytes[..len], dec), state))
}

/// Encode `inst` at address `ip` into `out`, returning the byte count written (`2` or `4`).
#[cfg(feature = "encode")]
pub fn encode(inst: &Instruction<'_>, ip: u64, out: &mut [u8]) -> Result<usize> {
    let (word, len) = codec::encode_word(inst, ip)?;
    if inst.profile.mode == 32 && ip > u32::MAX as u64 {
        return Err(Error::Range);
    }
    if ip & ip_align_mask(&inst.profile) != 0 {
        return Err(Error::Alignment);
    }
    // Verify round-trip decoding reproduces the same form, modifiers, and operands.
    let mut buf = [0u8; 4];
    if len == 2 {
        buf[..2].copy_from_slice(&(word as u16).to_le_bytes());
    } else {
        buf.copy_from_slice(&word.to_le_bytes());
    }
    let check = codec::decode_word(&inst.profile, ip, word, len)?;
    if check.form as u32 != inst.code || check.operands != inst.operands {
        return Err(Error::Operand);
    }
    varcha_core::emit(out, &buf[..len])
}

/// Validate `inst` against its profile, form, modifiers, and operands,
/// refresh derived fields (`advance`, `flow`, `mnemonic`, `available`,
/// `effects`), and detach `bytes`.
#[cfg(feature = "encode")]
pub fn exact(inst: &Instruction<'_>) -> Result<Instruction<'static>> {
    check_profile(inst.profile)?;
    if inst.profile.mode == 32 && inst.ip > u32::MAX as u64 {
        return Err(Error::Range);
    }
    if inst.ip & ip_align_mask(&inst.profile) != 0 {
        return Err(Error::Alignment);
    }
    let (word, len) = codec::encode_word(inst, inst.ip)?;
    let dec = codec::decode_word(&inst.profile, inst.ip, word, len)?;
    if dec.form as u32 != inst.code || dec.operands != inst.operands {
        return Err(Error::Operand);
    }
    if inst.profile.options & opt::STRICT != 0 && !dec.available {
        return Err(Error::Profile);
    }
    Ok(codec::populate(inst.profile, inst.ip, &[], dec))
}

#[cfg(test)]
mod opt_tests {
    use super::*;

    #[test]
    fn opt_and_ext_match_profile_check() {
        assert_eq!(opt::DEFAULT, DEFAULT.options);
        assert_eq!(ext::DEFAULT, DEFAULT.extensions);
        assert!(check_profile(RV32).is_ok());
        assert!(check_profile(RV64).is_ok());
        assert!(check_profile(RV32I.with_extensions(ext::MASK).with_options(opt::MASK)).is_ok());
        assert_eq!(
            check_profile(Profile::new(Target::X86, 64)),
            Err(Error::Unsupported)
        );
        assert_eq!(
            check_profile(Profile::new(Target::Riscv, 128)),
            Err(Error::Profile)
        );
        assert_eq!(
            check_profile(RV64.with_options(1 << 2)),
            Err(Error::Profile)
        );
        assert_eq!(
            check_profile(RV64.with_extensions(1 << 28)),
            Err(Error::Profile)
        );
        assert_eq!(
            check_profile(RV64.with_extensions_1(1)),
            Err(Error::Profile)
        );
        assert_eq!(
            check_profile(RV64.with_extensions_2(1)),
            Err(Error::Profile)
        );
    }
}
