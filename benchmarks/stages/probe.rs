//! Public single-instruction call shapes for static compiler diagnostics.
//! Built independently, never linked into the timing executable.
use varcha::{Instruction, Profile, Result, State, Summary, x86 as x};

#[cfg(feature = "compact")]
pub fn compact<'a>(
    decoder: &'a x::CompactDecoder,
    bytes: &'a [u8],
    ip: u64,
) -> Result<x::CompactInstruction<'a>> {
    decoder.decode(bytes, ip, true)
}

#[cfg(feature = "compact")]
pub fn summary(decoder: &x::CompactDecoder, bytes: &[u8], ip: u64) -> Result<Summary> {
    decoder.summary(bytes, ip, true)
}

#[cfg(feature = "compact")]
pub fn expand<'a>(
    decoder: &'a x::CompactDecoder,
    bytes: &'a [u8],
    ip: u64,
) -> Result<Instruction<'a>> {
    Ok(decoder.decode(bytes, ip, true)?.expand())
}

pub fn raw(p: Profile, bytes: &[u8], ip: u64) -> Result<(Instruction<'_>, State)> {
    x::decode(p, bytes, ip, State::default(), true)
}

pub fn scan(p: Profile, bytes: &[u8], ip: u64) -> Result<Summary> {
    x::decode_summary(p, bytes, ip, 0, true)
}
