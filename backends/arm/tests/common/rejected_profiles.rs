// Unsupported mode and option bits for negative tests. None of these
// combinations is advertised by the AArch64 implementation.
pub const A32: varcha_core::Profile = varcha_core::Profile::new(varcha_core::Target::Arm, 32);
pub const THUMB: varcha_core::Profile = varcha_core::Profile::new(varcha_core::Target::Arm, 16);
pub const M_PROFILE: u64 = 2;
pub const MVE: u64 = 4;
pub const A32_R: varcha_core::Profile = A32.with_extensions_hi(1 << 5);
pub const THUMB_R: varcha_core::Profile = THUMB.with_extensions_hi(1 << 5);
pub const BIG_ENDIAN: u64 = 1;
