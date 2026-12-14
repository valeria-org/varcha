//! Explicit call boundaries for measuring inlined ABI costs in a fixed build.
#![no_std]
use current::{CompactDecoder, CompactInstruction};
use varcha_core::{Instruction, Profile, Result, State, Summary};
#[inline(never)]
pub fn before(
    p: Profile,
    bytes: &[u8],
    ip: u64,
    s: State,
    last: bool,
) -> Result<(Instruction<'_>, State)> {
    archived::decode(p, bytes, ip, s, last)
}
#[inline(never)]
pub fn after(
    p: Profile,
    bytes: &[u8],
    ip: u64,
    s: State,
    last: bool,
) -> Result<(Instruction<'_>, State)> {
    current::decode(p, bytes, ip, s, last)
}
#[inline(never)]
pub fn read<'a>(
    d: &'a CompactDecoder,
    bytes: &'a [u8],
    ip: u64,
    s: State,
    last: bool,
) -> Result<(CompactInstruction<'a>, State)> {
    d.read(bytes, ip, s, last)
}
#[inline(never)]
pub fn scan(
    d: &CompactDecoder,
    bytes: &[u8],
    ip: u64,
    s: State,
    position: usize,
    last: bool,
) -> Result<(Summary, State)> {
    d.scan(bytes, ip, s, position, last)
}

#[cfg(compact_baseline)]
#[inline(never)]
pub fn archived_read<'a>(
    d: &'a archived::CompactDecoder,
    bytes: &'a [u8],
    ip: u64,
    s: State,
    last: bool,
) -> Result<(archived::CompactInstruction<'a>, State)> {
    d.read(bytes, ip, s, last)
}
#[cfg(compact_baseline)]
#[inline(never)]
pub fn archived_scan(
    d: &archived::CompactDecoder,
    bytes: &[u8],
    ip: u64,
    s: State,
    position: usize,
    last: bool,
) -> Result<(Summary, State)> {
    d.scan(bytes, ip, s, position, last)
}
